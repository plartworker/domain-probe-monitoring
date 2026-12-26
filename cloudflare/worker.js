// Domain Probe Monitoring — Cloudflare Worker version.
// ES module Worker. No Node APIs, no fs, no Buffer.
// Persistence via the PROBE_DB binding (a Cloudflare D1 database,
// table kv_store with key/value text columns). The Node version in
// the repository root is unchanged and uses data/*.json files
// instead; this Worker is a separate deployment target with the
// same /api/* JSON shapes and the same probe logic.
// This is NOT an export of the hosted Muse artifact; it was rebuilt
// from the described behaviour. See cloudflare/README.md.

const PRESETS = ["doc.hidns.vip", "google.com", "github.com", "cloudflare.com", "baidu.com"];
// Layered judgement (see dominpro.md design): DNS -> TCP -> TLS -> HTTP,
// short-circuiting at the first failed stage. The DNS stage considers only
// A/AAAA/CNAME: a domain with nothing but NS records (e.g. doc.hidns.vip)
// fails DNS here even though it is resolvable in the wider sense. Only A
// and AAAA are queried — a CNAME chain rides along in those answers, so
// the CNAME method is derived from answer record types. That keeps each
// probe at 2 DoH subrequests: a full round shares the Workers free-plan
// budget of 50 subrequests per invocation, and 8+ probes at 3 queries
// each (plus TCP connects and the HTTPS fetch) blew through it, marking
// healthy domains offline (2026-12-26).
const DNS_TYPES = ["A", "AAAA"];
const DNS_RECORD_METHODS = { 1: "A", 28: "AAAA", 5: "CNAME" };
const MAX_PROBES = 20;
// Split rounds: one invocation shares the Workers free-plan budget of
// 50 subrequests, and a probe costs ~4 (2 DoH + TCP + HTTPS fetch).
// A full round therefore probes at most this many domains and rotates
// through the rest on later rounds, so 20 domains stay probeable on
// the free plan (each domain then checks every groupCount rounds).
// At or below the group size nothing changes: one group, every round.
const PROBE_GROUP_SIZE = 8;
export function splitProbeGroups(domains) {
  const groups = [];
  for (let i = 0; i < domains.length; i += PROBE_GROUP_SIZE) {
    groups.push(domains.slice(i, i + PROBE_GROUP_SIZE));
  }
  return groups.length ? groups : [[]];
}
const DEFAULT_BACKGROUND_URL = "https://heixmi.com/wp-content/uploads/2025/06/19.jpg";
const MAX_IMAGE_BYTES = 10 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 8000;
const TCP_TIMEOUT_MS = 3000;
const HTTP_ALLOWED_STATUSES = [200, 301, 302];
// Latency bands per stage (warning / critical upper bounds, ms).
// A breach never marks a probe offline on its own: it degrades the
// status and, after LATENCY_DEBOUNCE_ROUNDS consecutive breaching
// rounds, alerts. The bounds sit above the normal baseline of the
// Worker's own measurement path (egress proxy + DoH), so ordinary
// jitter does not flap alerts: DNS/TCP/TLS/HTTP timings routinely
// run in the low hundreds of ms from this vantage point.
const LATENCY_BANDS = {
  dnsMs: [200, 800],
  tcpMs: [300, 900],
  tlsMs: [400, 1200],
  ttfbMs: [1500, 4000],
};
const ALERT_DEBOUNCE_ROUNDS = 3;
const LATENCY_DEBOUNCE_ROUNDS = 5;
const RECOVERY_ROUNDS = 2;
const ALERT_COOLDOWN_MS = 10 * 60 * 1000;

// Worst latency band breached by one round's stage timings.
// Exported (named) so the harness can unit-test the band logic;
// the Worker runtime only uses the default export.
// bands is the resolved per-probe band table (see
// resolveLatencyBands); omitted means the global LATENCY_BANDS.
export function stageLatencyLevel(timings, bands) {
  let level = "none";
  const table = bands || LATENCY_BANDS;
  for (const key of ["dnsMs", "tcpMs", "tlsMs", "ttfbMs"]) {
    const ms = timings && timings[key];
    if (typeof ms !== "number") continue;
    const band = table[key];
    if (ms > band[1]) return "critical";
    if (ms > band[0]) level = "warning";
  }
  return level;
}

// Per-domain latency bands: a probe may override any subset of the
// four stages; stages it does not mention keep the global bounds.
// Stored on the probe object (latencyBands), so it persists with the
// probe list, travels through config export/import, and reaches
// reporter nodes through GET /api/probes. null/undefined = no
// overrides (global bounds); an empty object normalizes to null.
// Returns undefined for malformed input (wrong shape, non-positive
// or non-finite bounds, warning >= critical); callers that read
// stored data sanitize undefined to null, callers that accept user
// input reject it with 400.
export function parseLatencyBands(raw) {
  if (raw == null) return null;
  if (typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const out = {};
  for (const key of ["dnsMs", "tcpMs", "tlsMs", "ttfbMs"]) {
    if (raw[key] === undefined) continue;
    const pair = raw[key];
    if (!Array.isArray(pair) || pair.length !== 2) return undefined;
    const warn = Number(pair[0]);
    const crit = Number(pair[1]);
    if (!Number.isFinite(warn) || !Number.isFinite(crit) || warn <= 0 || warn >= crit) return undefined;
    out[key] = [warn, crit];
  }
  return out;
}

// Effective band table for one probe: global bounds with the probe's
// overrides applied. Exported for the harness and for reporter nodes
// (server.js mirrors this function).
export function resolveLatencyBands(probe) {
  const overrides = probe && parseLatencyBands(probe.latencyBands);
  if (!overrides || Object.keys(overrides).length === 0) return LATENCY_BANDS;
  return { ...LATENCY_BANDS, ...overrides };
}

function newProbe(domain) {
  return {
    domain,
    paused: false,
    status: "unknown",
    availability: null,
    recentLatencyMs: null,
    averageLatencyMs: null,
    checkCount: 0,
    lastCheckAt: null,
    resolvedIp: null,
    resolutionMethods: [],
    consecutiveFailures: 0,
    consecutiveHealthy: 0,
    consecutiveLatencyBreaches: 0,
    // Multi-node consensus (phase 2), recomputed every round from
    // the fresh node reports: divergent = the voters split on
    // offline; consensusVoters/consensusOffline = the vote count
    // behind the last verdict (0/0 in single mode).
    divergent: false,
    consensusVoters: 0,
    consensusOffline: 0,
    latencyLevel: "none",
    failureStage: null,
    stageTimings: null,
    certDays: null,
    certExpiring: false,
    alerted: false,
    alertedLevel: null,
    alertCooldowns: { warning: 0, critical: 0 },
    // Authority routing (renovation plan §3): which source judged
    // this probe last — "worker" (this Worker), "node:<id>" (a
    // reporting node), or "none-stale" (the configured authority
    // node has gone silent; the verdict is unknown and the streaks
    // are frozen). The Worker's own result for an authority-judged
    // round is kept as display-only evidence, never written into
    // the verdict fields. authorityNode names the configured node
    // (null when the Worker judges).
    authority: "worker",
    authorityNode: null,
    authorityStaleMs: null,
    workerEvidence: null,
    // Per-domain latency-band overrides (parseLatencyBands shape);
    // null means the global LATENCY_BANDS apply to this probe.
    latencyBands: null,
    // Maintenance window: alerts are silenced while Date.now() is
    // before this epoch-ms timestamp; probing, history and streaks
    // keep running, so a still-down domain alerts as soon as the
    // window ends. Null = no window. Runtime state, not config: it
    // is excluded from config export/import.
    maintenanceUntil: null,
    history: [], // last 40 statuses, oldest first
    lastResult: null,
  };
}

function seedProbes() {
  return PRESETS.map((domain) => newProbe(domain));
}

function clampBrightness(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 100;
  return Math.min(200, Math.max(60, Math.round(n)));
}

// Check counts reset to zero at midnight (Asia/Shanghai) each day.
function todayKey() {
  return new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Shanghai", year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date());
}

function normalizeProbes(raw) {
  if (!Array.isArray(raw) || raw.length === 0) return seedProbes();
  const probes = raw.map((p) => {
    const probe = { ...newProbe(p.domain), ...p, history: Array.isArray(p.history) ? p.history.slice(-40) : [] };
    // Stored bands are never trusted blindly: malformed or empty
    // overrides fall back to the global bounds.
    const bands = parseLatencyBands(probe.latencyBands);
    probe.latencyBands = bands && Object.keys(bands).length ? bands : null;
    probe.maintenanceUntil = typeof probe.maintenanceUntil === "number" && Number.isFinite(probe.maintenanceUntil) ? probe.maintenanceUntil : null;
    return probe;
  });
  return probes.slice(0, MAX_PROBES);
}

function normalizeBackground(raw) {
  if (!raw || typeof raw !== "object") {
    return { imageUrl: null, sourceUrl: null, brightness: 100, isCustom: false };
  }
  return {
    imageUrl: typeof raw.imageUrl === "string" ? raw.imageUrl : null,
    sourceUrl: typeof raw.sourceUrl === "string" ? raw.sourceUrl : null,
    brightness: clampBrightness(raw.brightness),
    isCustom: raw.isCustom === true,
  };
}

// ---------- D1 helpers ----------
// env.PROBE_DB is a D1 database. All state lives in one key/value
// table (kv_store), one row per key, values stored as JSON text.
// D1's free plan allows 100,000 rows written/day, so every probe
// round persists immediately, unlike KV's 1,000 writes/day.

function clampIntervalMs(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 30000;
  return Math.min(300000, Math.max(10000, Math.round(n)));
}

async function saveSettings(env, settings) {
  await dbPut(env, "settings", JSON.stringify(settings));
}

async function loadState(env, options) {
  const byKey = {};
  try {
    // Probe paths never need the self-hosted default background
    // chunks (~290KB of base64): reading them on every request
    // slows every API call and burns D1 read quota. Only the
    // background endpoints load them; everything else excludes the
    // chunk rows (and the manifest) with NOT LIKE. The legacy
    // single-row default-background key does not match the pattern
    // and still loads when present.
    // D1 read-row optimization (2026-12-26): loadState only consumes
    // the fixed keys below (plus default-bg-* chunks for the
    // background endpoints). Reading the whole kv_store (138 rows:
    // daily:* history, node-report:*, auth-fail:*...) on every
    // request/cron minute burned ~1.2M read rows/day; fetch by
    // primary key instead (~12 rows).
    const stateKeys = ["probes", "background", "count-date", "last-full-round-at",
      "events", "alert-settings", "admin-password", "admin-password-salt",
      "admin-password-hash", "settings", "authority-config", "node-stale-alerts",
      "default-background", "round-group"];
    const marks = stateKeys.map(() => "?").join(",");
    const sql = options && options.skipBackgroundChunks
      ? `SELECT key, value FROM kv_store WHERE key IN (${marks})`
      : `SELECT key, value FROM kv_store WHERE key IN (${marks}) OR (key >= 'default-bg-' AND key < 'default-bg.')`;
    const rows = await env.PROBE_DB.prepare(sql).bind(...stateKeys).all();
    for (const row of (rows && rows.results) || []) byKey[row.key] = row.value;
  } catch {
    // Empty/missing table: fall through with defaults.
  }
  const parse = (key) => {
    try {
      return byKey[key] ? JSON.parse(byKey[key]) : null;
    } catch {
      return null;
    }
  };
  const probesRaw = parse("probes");
  const backgroundRaw = parse("background");
  const countDate = byKey["count-date"] || null;
  const lastFullRoundAt = byKey["last-full-round-at"] || null;
  const eventsRaw = parse("events");
  const alertRaw = parse("alert-settings");
  let passwordSalt = null;
  let passwordHash = null;
  const pw = parse("admin-password");
  if (pw) {
    passwordSalt = pw.salt || null;
    passwordHash = pw.hash || null;
  }
  if (!passwordSalt || !passwordHash) {
    passwordSalt = byKey["admin-password-salt"] || null;
    passwordHash = byKey["admin-password-hash"] || null;
  }
  const settingsRaw = parse("settings");
  const authorityConfig = parseAuthorityConfig(parse("authority-config"));
  const nodeStaleAlerts = parseNodeStaleAlerts(parse("node-stale-alerts"));
  // Self-hosted default background: the image lives in D1 as base64
  // chunks (default-bg-0, default-bg-1, ...) so no single value is
  // huge; a legacy single-row default-background is also accepted.
  // When present, the page never fetches the external default URL.
  let defaultBackground = null;
  if (byKey["default-background"]) {
    defaultBackground = byKey["default-background"];
  } else {
    // Chunks count only when the manifest row (written last by the
    // seeder) matches: a partial seed must fall back to the external
    // URL instead of serving a truncated image.
    const parts = [];
    for (let i = 0; byKey["default-bg-" + i] !== undefined; i++) parts.push(byKey["default-bg-" + i]);
    if (parts.length && byKey["default-bg-count"] === String(parts.length)) {
      defaultBackground = parts.join("");
    }
  }
  if (defaultBackground && !defaultBackground.startsWith("data:image/")) defaultBackground = null;
  const seeded = probesRaw === null;
  return {
    probes: normalizeProbes(probesRaw),
    // The exact stored text of the probes row, from the same SELECT
    // as the parsed probes above: compare-and-swap saves compare
    // against this, so a round can never overwrite a concurrent
    // writer's changes to the row.
    probesRaw: typeof byKey["probes"] === "string" ? byKey["probes"] : null,
    background: normalizeBackground(backgroundRaw),
    countDate,
    lastFullRoundAt,
    events: Array.isArray(eventsRaw) ? eventsRaw.slice(0, 50) : [],
    alertSettings: normalizeAlertSettings(alertRaw),
    authorityConfig,
    nodeStaleAlerts,
    passwordSet: !!(passwordSalt && passwordHash),
    passwordSalt,
    passwordHash,
    pollIntervalMs: clampIntervalMs(settingsRaw && settingsRaw.pollIntervalMs),
    // Next split-round group to probe (see PROBE_GROUP_SIZE). Stored
    // raw and taken modulo the current group count at round time, so
    // probe-list changes never strand the rotation.
    roundGroup: (() => { const n = parseInt(byKey["round-group"], 10); return Number.isFinite(n) && n > 0 ? n : 0; })(),
    defaultBackground,
    seeded,
  };
}

// Management password: salted SHA-256, stored as hex in D1. The
// plaintext password is never stored. Viewing (GET) stays open; every
// change (POST) requires the password.
async function sha256Hex(text) {
  const data = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(data)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function checkPassword(state, password) {
  if (!state.passwordSet) return false;
  if (typeof password !== "string" || !password) return false;
  return (await sha256Hex(state.passwordSalt + ":" + password)) === state.passwordHash;
}

function requestPassword(request) {
  return request.headers.get("x-probe-password") || "";
}

// Brute-force protection: failed password guesses are counted per
// client IP in D1. 5 failures inside 15 minutes lock that IP out of
// password checks for 15 minutes; while locked, no guess can succeed
// on any password endpoint (including the /api/auth/status oracle),
// so a correct password cannot land until the lock expires. Only
// non-empty guesses are counted: a request without a password
// carries no guess. A successful check clears the IP's record.
// State lives in D1 (row auth-fail:<ip>), not memory, because Worker
// isolates are stateless.
const AUTH_MAX_FAILURES = 5;
const AUTH_WINDOW_MS = 15 * 60 * 1000;
const AUTH_LOCK_MS = 15 * 60 * 1000;

function clientIp(request) {
  const cf = request.headers.get("cf-connecting-ip");
  if (cf) return cf.trim();
  const xff = request.headers.get("x-forwarded-for");
  if (xff) return xff.split(",")[0].trim() || "unknown";
  return "unknown";
}

// GET rate limit: per-IP fixed window, counted in isolate memory.
// 120 requests per minute per IP is far above page polling (about 4
// requests a minute per open tab) and far below a hammering loop, and
// a rejected request never touches D1, so the limiter itself cannot
// burn the D1 write budget. It is deliberately isolate-local: unlike
// the password limiter above, a D1-backed counter would spend one
// write per request and turn an abusive reader into a write-quota
// outage for everyone. Requests without an identifiable IP
// ("unknown": local dev, the test harness) are not limited —
// Cloudflare always sets CF-Connecting-IP in production, so a real
// client cannot reach this path. POSTs are not limited here: they are
// password-gated (with their own guess limiter) or, for the node
// report endpoint, token-authed. The public /status page and badge
// are not limited either: the badge is fetched through shared
// proxies (e.g. GitHub Camo), so per-IP limiting would break it for
// everyone behind one.
const RATE_LIMIT_MAX = 120;
const RATE_LIMIT_WINDOW_MS = 60 * 1000;
const rateLimitBuckets = new Map();
function checkRateLimit(request) {
  const ip = clientIp(request);
  if (ip === "unknown") return null;
  const now = Date.now();
  let bucket = rateLimitBuckets.get(ip);
  if (!bucket || now >= bucket.resetAt) {
    bucket = { count: 1, resetAt: now + RATE_LIMIT_WINDOW_MS };
    rateLimitBuckets.set(ip, bucket);
    if (rateLimitBuckets.size > 5000) {
      for (const [key, b] of rateLimitBuckets) if (now >= b.resetAt) rateLimitBuckets.delete(key);
    }
    return null;
  }
  if (bucket.count < RATE_LIMIT_MAX) {
    bucket.count++;
    return null;
  }
  return Math.ceil((bucket.resetAt - now) / 1000);
}
// Test hook: the harness shares one isolate, so its requests would
// otherwise all land in one window. Production code never calls it.
export function __resetRateLimiter() {
  rateLimitBuckets.clear();
}

async function getAuthFailures(env, ip) {
  try {
    const row = await env.PROBE_DB.prepare("SELECT value FROM kv_store WHERE key = ?1").bind("auth-fail:" + ip).first();
    if (!row || typeof row.value !== "string") return null;
    const rec = JSON.parse(row.value);
    if (!rec || typeof rec !== "object") return null;
    return rec;
  } catch {
    return null;
  }
}

async function authLockRemainingS(env, ip) {
  const rec = await getAuthFailures(env, ip);
  if (!rec || !rec.lockedUntil) return 0;
  const s = Math.ceil((rec.lockedUntil - Date.now()) / 1000);
  return s > 0 ? s : 0;
}

async function noteAuthFailure(env, ip) {
  const now = Date.now();
  let rec = await getAuthFailures(env, ip);
  if (!rec || (rec.lockedUntil && now >= rec.lockedUntil) || (rec.firstAt && now - rec.firstAt > AUTH_WINDOW_MS)) {
    rec = { count: 0, firstAt: now, lockedUntil: 0 };
  }
  rec.count += 1;
  if (rec.count >= AUTH_MAX_FAILURES) rec.lockedUntil = now + AUTH_LOCK_MS;
  await dbPut(env, "auth-fail:" + ip, JSON.stringify(rec));
  return rec;
}

async function clearAuthFailures(env, ip) {
  await dbDelete(env, "auth-fail:" + ip);
}

// Verifies one password guess under the limiter. Returns "ok",
// "wrong", or "locked" (with retryAfter seconds).
async function verifyPassword(env, state, request, password) {
  const ip = clientIp(request);
  const lockedFor = await authLockRemainingS(env, ip);
  if (lockedFor > 0) return { result: "locked", retryAfter: lockedFor };
  if (await checkPassword(state, password)) {
    await clearAuthFailures(env, ip);
    return { result: "ok" };
  }
  if (typeof password === "string" && password) {
    const rec = await noteAuthFailure(env, ip);
    if (rec.lockedUntil && Date.now() < rec.lockedUntil) {
      return { result: "locked", retryAfter: Math.ceil((rec.lockedUntil - Date.now()) / 1000) };
    }
  }
  return { result: "wrong" };
}

function lockedResponse(retryAfter) {
  return jsonResponse({ error: "Too many failed attempts, try again later" }, 429, { "Retry-After": String(retryAfter) });
}

async function dbPut(env, key, value) {
  await env.PROBE_DB.prepare(
    "INSERT INTO kv_store (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
  ).bind(key, value).run();
}

async function dbDelete(env, key) {
  await env.PROBE_DB.prepare("DELETE FROM kv_store WHERE key = ?1").bind(key).run();
}

// Keys writable through /api/admin/kv. The password rows are excluded:
// the management password changes only via /api/auth/password, which
// stores it as a salted hash, never as plaintext.
function isAdminKvKey(key) {
  if (typeof key !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(key)) return false;
  return key !== "admin-password" && key !== "admin-password-salt" && key !== "admin-password-hash";
}

async function savePassword(env, password) {
  const salt = [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");
  const hash = await sha256Hex(salt + ":" + password);
  await dbPut(env, "admin-password", JSON.stringify({ salt, hash }));
}

async function saveProbes(env, probes) {
  await dbPut(env, "probes", JSON.stringify(probes));
}

async function saveCountDate(env, date) {
  await dbPut(env, "count-date", date);
}

async function saveLastFullRoundAt(env, iso) {
  await dbPut(env, "last-full-round-at", iso);
}

// Node-stale alert state (row "node-stale-alerts"): a map from
// nodeId to the epoch-ms when its current silence episode was first
// observed. Presence in the map means the "lost" alert for this
// episode was already sent; the entry is removed when the node
// reports again (after the "recovered" alert) or when the node is
// removed. Runtime state, never exported in config backups.
function parseNodeStaleAlerts(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {};
  const out = {};
  for (const [id, v] of Object.entries(raw)) {
    if (typeof v === "number" && Number.isFinite(v)) out[id] = v;
  }
  return out;
}

async function saveEvents(env, events) {
  await dbPut(env, "events", JSON.stringify(events.slice(0, 50)));
}

// Multi-node reporting (phase 1): reporter nodes upload their own
// round results; the Worker stores only the latest report per node
// (row "node-report:<nodeId>"). A node older than NODE_STALE_MS
// without a report counts as unreachable.
const NODE_STALE_MS = 3 * 60 * 1000;

// Multi-node consensus (phase 2): an outage verdict is a majority
// vote over the fresh voters — this Worker plus every reporting
// node with a fresh report. "unknown" abstains: it is inconclusive
// either way. With no fresh node vote the Worker decides alone
// (single mode, behaviour unchanged). A split vote is divergent:
// the round is inconclusive, the alert streaks pause, and no
// outage alert fires. Latency verdicts stay Worker-only: latency
// is path-dependent, so a second vantage point's timings never
// confirm or veto a latency warning — only a split offline vote
// pauses the latency streak too, as part of the inconclusive round.
// Exported (named) so the harness can unit-test the vote math.
export function computeConsensus(workerStatus, nodeStatuses) {
  const votes = [];
  if (workerStatus !== "unknown") votes.push(workerStatus);
  for (const s of nodeStatuses) if (s !== "unknown") votes.push(s);
  const total = votes.length;
  const offline = votes.filter((s) => s === "offline").length;
  return {
    mode: nodeStatuses.length ? "consensus" : "single",
    confirmedOffline: total > 0 && offline * 2 > total,
    confirmedHealthy: total > 0 && offline === 0,
    divergent: total > 1 && offline > 0 && offline < total,
    voters: total,
    offlineVotes: offline,
  };
}

// The consensus verdict for one domain in one round, from the
// fresh node reports only. Returns null when no fresh node voted
// for the domain (single mode). Stale reports never vote: a silent
// node falls back to single-node judgement instead of vetoing.
function consensusFor(domain, workerStatus, nodeReports, now) {
  const statuses = [];
  for (const n of nodeReports || []) {
    const age = now - (typeof n.receivedAt === "number" ? n.receivedAt : 0);
    if (age > NODE_STALE_MS) continue;
    const r = (n.results || []).find((x) => x.domain === domain);
    if (r && typeof r.status === "string") statuses.push(r.status);
  }
  if (!statuses.length) return null;
  return { ...computeConsensus(workerStatus, statuses), nodeStatuses: statuses };
}

// Consensus decides the card status, not just the alert streaks
// (2026-12-26): a single vantage point failing — the Worker's
// shared egress IPs rate-limited, or the Worker probing its own
// apex hostname and looping inside Cloudflare (HTTP 522) — must not
// paint the card offline while external nodes see the site up.
// Offline requires an offline majority of fresh votes; otherwise a
// healthy vote wins the card (ties go healthy: one vantage reaching
// the site proves it is up for someone). The divergent tag still
// marks the split, and the Worker's own verdict stays in the reason.
// Exported (named) so the harness can unit-test the override math.
export function consensusFinalResult(result, consensus) {
  if (!consensus || consensus.mode !== "consensus") return result;
  const healthyVotes = consensus.voters - consensus.offlineVotes;
  const offlineMajority = consensus.offlineVotes * 2 > consensus.voters;
  if (offlineMajority && result.status !== "offline") {
    return {
      ...result,
      status: "offline",
      reason: "Consensus offline: " + consensus.offlineVotes + "/" + consensus.voters + " vantages down; Worker verdict " + result.status,
      consensusOverride: true,
      workerStatus: result.status,
    };
  }
  if (!offlineMajority && healthyVotes > 0 && (result.status === "offline" || result.status === "unknown")) {
    const status = (consensus.nodeStatuses || []).includes("degraded") ? "degraded" : "online";
    return {
      ...result,
      status,
      failureStage: null,
      latencyLevel: "none",
      reason: "Consensus " + status + ": " + healthyVotes + "/" + consensus.voters + " vantages healthy; Worker verdict " + result.status + (result.reason ? " (" + result.reason + ")" : ""),
      consensusOverride: true,
      workerStatus: result.status,
    };
  }
  return result;
}

// Node tokens: each is a random 256-bit secret shown once at
// issuance; only its salted SHA-256 hash is stored (row
// "node-tokens": [{id, nodeId, salt, hash, createdAt}]). A token
// authenticates report uploads only — never management changes —
// and is bound to the nodeId given at issuance. A wrong token is a
// plain 401: guessing a 256-bit random token is infeasible, so no
// lockout counter is kept.
async function loadNodeTokens(env) {
  try {
    const row = await env.PROBE_DB.prepare("SELECT value FROM kv_store WHERE key = ?1").bind("node-tokens").first();
    if (row && typeof row.value === "string") {
      const list = JSON.parse(row.value);
      if (Array.isArray(list)) return list.filter((t) => t && typeof t === "object" && typeof t.salt === "string" && typeof t.hash === "string" && typeof t.nodeId === "string");
    }
  } catch { /* a corrupt row behaves as no tokens */ }
  return [];
}

async function saveNodeTokens(env, list) {
  await dbPut(env, "node-tokens", JSON.stringify(list));
}

async function checkNodeToken(env, token) {
  if (typeof token !== "string" || !token) return null;
  const list = await loadNodeTokens(env);
  for (const t of list) {
    if ((await sha256Hex(t.salt + ":" + token)) === t.hash) return t;
  }
  return null;
}

const AUTHORITY_STALE_MS_DEFAULT = 180000;

// Validate the authority-config value (renovation plan §5.2). A
// missing key, unparseable JSON, or a structurally invalid value all
// fall back to null (current behavior: every domain is
// Worker-judged), so a broken config can never break judging. A
// single malformed mapping entry is dropped; the rest still apply.
function parseAuthorityConfig(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  if (raw.version !== undefined && raw.version !== 1) return null;
  if (raw.authorities !== undefined && (typeof raw.authorities !== "object" || raw.authorities === null || Array.isArray(raw.authorities))) return null;
  const authorities = {};
  for (const [domain, entry] of Object.entries(raw.authorities || {})) {
    if (!entry || typeof entry !== "object") continue;
    if (entry.type === "worker") authorities[domain] = { type: "worker" };
    else if (entry.type === "node" && typeof entry.nodeId === "string" && entry.nodeId) authorities[domain] = { type: "node", nodeId: entry.nodeId };
  }
  let staleMs = AUTHORITY_STALE_MS_DEFAULT;
  if (raw.staleMs !== undefined) {
    if (typeof raw.staleMs !== "number" || !Number.isFinite(raw.staleMs) || raw.staleMs <= 0) return null;
    staleMs = raw.staleMs;
  }
  if (raw.onStale !== undefined && raw.onStale !== "unknown") return null;
  return { version: 1, authorities, staleMs, onStale: "unknown" };
}

async function saveAuthorityConfig(env, config) {
  if (!config) await dbDelete(env, "authority-config");
  else await dbPut(env, "authority-config", JSON.stringify(config));
}

// Resolve this round's judging authority for one domain (plan §3.2).
// Returns { source, verdict, ageMs, staleMs, nodeId, noVerdict }:
//  - source "worker": this Worker judges (no mapping, an explicit
//    worker mapping, or the configured node has never reported —
//    the "nodeId does not exist" fallback of §5.2).
//  - source "node:<id>": the node's fresh report judges; verdict is
//    the node's result object for the domain.
//  - source "none-stale": the configured node has reported before
//    but its latest report is older than staleMs, or it carries no
//    verdict for this domain. The Worker must NOT take over: the
//    verdict is unknown and the streaks freeze. This deliberately
//    differs from the consensus rule (a silent node drops out and
//    the Worker decides alone) — for an authority domain the
//    Worker's own verdict is the untrusted one (plan §3.2).
export function resolveAuthority(domain, authorityConfig, nodeReports, now) {
  const mapping = authorityConfig && authorityConfig.authorities && authorityConfig.authorities[domain];
  if (!mapping || mapping.type === "worker") return { source: "worker", verdict: null, ageMs: 0, staleMs: 0, nodeId: null };
  const staleMs = authorityConfig.staleMs || AUTHORITY_STALE_MS_DEFAULT;
  const report = (nodeReports || []).find((n) => n.nodeId === mapping.nodeId);
  if (!report) return { source: "worker", verdict: null, ageMs: 0, staleMs, nodeId: mapping.nodeId };
  const ageMs = now - (typeof report.receivedAt === "number" ? report.receivedAt : 0);
  if (ageMs > staleMs) return { source: "none-stale", verdict: null, ageMs, staleMs, nodeId: mapping.nodeId };
  const verdict = (report.results || []).find((r) => r.domain === domain) || null;
  if (!verdict) return { source: "none-stale", verdict: null, ageMs, staleMs, nodeId: mapping.nodeId, noVerdict: true };
  return { source: "node:" + mapping.nodeId, verdict, ageMs, staleMs, nodeId: mapping.nodeId };
}

async function readNodeReports(env) {
  const all = await env.PROBE_DB.prepare("SELECT key, value FROM kv_store WHERE key >= 'node-report:' AND key < 'node-report;'").all();
  const rows = ((all && all.results) || []).map((r) => {
    try { return JSON.parse(r.value); } catch { return null; }
  }).filter((r) => r && typeof r === "object" && typeof r.nodeId === "string" && Array.isArray(r.results));
  rows.sort((a, b) => String(a.nodeId).localeCompare(String(b.nodeId)));
  return rows;
}

// Node-stale alerts: a reporting node that has gone silent past
// NODE_STALE_MS gets one "lost" alert per episode and one
// "recovered" alert when it reports again. Nodes that never
// reported are not watched; removed nodes drop out silently. The
// alert names the domains the node judges, when the authority
// mapping points at it, because those domains fall back to unknown
// while it is silent. Called only from the scheduled handler, so a
// manual check never spams.
function authorityDomainsFor(nodeId, authorityConfig) {
  const out = [];
  const map = authorityConfig && authorityConfig.authorities;
  if (map && typeof map === "object") {
    for (const [domain, m] of Object.entries(map)) {
      if (m && m.type === "node" && m.nodeId === nodeId) out.push(domain);
    }
  }
  return out.sort();
}

function nodeStaleText(nodeId, report, ageMs, authorityConfig, isStale) {
  const hasTime = typeof report.receivedAt === "number" && Number.isFinite(report.receivedAt) && report.receivedAt > 0;
  const lastAt = hasTime ? alertTime(new Date(report.receivedAt).toISOString()) : "未知";
  const affected = authorityDomainsFor(nodeId, authorityConfig);
  const impact = affected.length ? "（影响：" + affected.join("、") + (isStale ? " 暂按未知处理）" : " 恢复节点裁决）") : "";
  if (isStale) {
    const mins = hasTime ? "已 " + Math.max(1, Math.floor(ageMs / 60000)) + " 分钟未上报" : "上报时间未知";
    return "[域名探针提醒] 节点 " + nodeId + " 失联：" + mins + "（最后上报 " + lastAt + "）" + impact;
  }
  return "[域名探针提醒] 节点 " + nodeId + " 已恢复上报（最后上报 " + lastAt + "）" + impact;
}

function collectNodeStaleAlerts(state, nodeReports, now) {
  const jobs = [];
  const alerted = { ...(state.nodeStaleAlerts || {}) };
  let changed = false;
  const seen = new Set();
  for (const n of nodeReports || []) {
    const nodeId = n.nodeId;
    seen.add(nodeId);
    const age = now - (typeof n.receivedAt === "number" ? n.receivedAt : 0);
    const stale = age > NODE_STALE_MS;
    if (stale && alerted[nodeId] === undefined) {
      alerted[nodeId] = now;
      changed = true;
      jobs.push({ level: "critical", kind: "node-stale", domain: null, text: nodeStaleText(nodeId, n, age, state.authorityConfig, true) });
    } else if (!stale && alerted[nodeId] !== undefined) {
      delete alerted[nodeId];
      changed = true;
      jobs.push({ level: "recovery", kind: "node-recovered", domain: null, text: nodeStaleText(nodeId, n, age, state.authorityConfig, false) });
    }
  }
  // A removed node drops out of the watch set without a recovery
  // notice: removal is a deliberate act, not a recovery.
  for (const id of Object.keys(alerted)) {
    if (!seen.has(id)) { delete alerted[id]; changed = true; }
  }
  return { jobs, alerted, changed };
}

async function saveAlertSettings(env, settings) {
  await dbPut(env, "alert-settings", JSON.stringify(settings));
}

function normalizeAlertSettings(raw) {
  if (!raw || typeof raw !== "object") return { type: "off" };
  if (raw.type === "webhook" && typeof raw.url === "string" && /^https?:\/\//.test(raw.url)) {
    return { type: "webhook", url: raw.url };
  }
  if (raw.type === "telegram" && typeof raw.botToken === "string" && raw.botToken && typeof raw.chatId === "string" && raw.chatId) {
    return {
      type: "telegram",
      botToken: raw.botToken,
      chatId: raw.chatId,
      botName: typeof raw.botName === "string" ? raw.botName : "",
      chatTitle: typeof raw.chatTitle === "string" ? raw.chatTitle : "",
      chatType: typeof raw.chatType === "string" ? raw.chatType : "",
    };
  }
  return { type: "off" };
}

function maskedAlertSettings(s) {
  const settings = normalizeAlertSettings(s);
  if (settings.type === "webhook") {
    let host = null;
    try { host = new URL(settings.url).host; } catch { host = null; }
    return { type: "webhook", configured: true, host };
  }
  if (settings.type === "telegram") {
    return { type: "telegram", configured: true, chatId: settings.chatId, botName: settings.botName || "", chatTitle: settings.chatTitle || "", chatType: settings.chatType || "" };
  }
  return { type: "off", configured: false };
}

// Resolve the bot and chat identity behind a token + chat ID, so the
// page can show what was actually subscribed (bot name, group/channel
// title) instead of the raw token. Throws with Telegram's message when
// the token is bad or the bot is not in the chat.
async function resolveTelegramInfo(botToken, chatId) {
  const meRes = await fetch("https://api.telegram.org/bot" + botToken + "/getMe");
  const me = await meRes.json().catch(() => ({}));
  if (!me.ok) throw new Error("Telegram Token 无效: " + (me.description || ("HTTP " + meRes.status)));
  const chatRes = await fetch("https://api.telegram.org/bot" + botToken + "/getChat", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ chat_id: chatId }),
  });
  const chat = await chatRes.json().catch(() => ({}));
  if (!chat.ok) throw new Error("读不到这个聊天: " + (chat.description || ("HTTP " + chatRes.status)) + "，请确认 Bot 已加入该群组/频道");
  const result = chat.result || {};
  return {
    botName: me.result && me.result.username ? "@" + me.result.username : (me.result && me.result.first_name ? me.result.first_name : ""),
    chatTitle: result.title || result.first_name || (result.username ? "@" + result.username : "") || String(chatId),
    chatType: result.type || "",
  };
}

// Daily reset: check counts go back to zero at midnight (Asia/Shanghai).
async function ensureDailyReset(env, state) {
  const today = todayKey();
  if (state.countDate === today) return false;
  state.probes.forEach((p) => { p.checkCount = 0; });
  await saveProbes(env, state.probes);
  await saveCountDate(env, today);
  state.countDate = today;
  return true;
}

function eventId(e) {
  return e.domain + "|" + e.at + "|" + e.from + ">" + e.to;
}

function appendEvents(state, fresh) {
  const withIds = fresh.map((e) => ({ ...e, id: eventId(e) }));
  const seen = new Set(withIds.map((e) => e.id));
  state.events = [...withIds, ...state.events.filter((e) => !seen.has(e.id))].slice(0, 50);
  return withIds;
}

function stageTimingSummary(timings) {
  if (!timings) return "";
  const parts = [];
  for (const [key, label] of [["dnsMs", "DNS"], ["tcpMs", "TCP"], ["tlsMs", "TLS"], ["ttfbMs", "TTFB"]]) {
    if (typeof timings[key] === "number") parts.push(label + " " + timings[key] + "ms");
  }
  return parts.join(" · ");
}

function alertTime(iso) {
  return new Intl.DateTimeFormat("zh-CN", { timeZone: "Asia/Shanghai", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }).format(new Date(iso));
}

// Debounced alert decisions (dominpro.md §3), gated by multi-node
// consensus (phase 2). Called only from the scheduled handler,
// after a round, for the probes checked in it:
//  - outage: 3 consecutive CONFIRMED offline rounds -> Critical, at
//    most once per 10-minute cooldown per level. "Confirmed" is
//    the consensus verdict in applyResult: with fresh node votes,
//    a split vote pauses the streak and no outage alert fires; with
//    no fresh node votes the Worker decides alone, as before.
//    Levels have separate cooldowns, so a Warning -> Critical
//    escalation notifies at once.
//  - latency: 5 consecutive rounds over a latency band -> Warning
//    (Critical past the band's upper bound). Latency stays a
//    Worker-only measurement; only a divergent round pauses it.
//  - recovery: 2 consecutive healthy rounds after an alert -> notice.
// A single failed round is jitter: it flips the displayed status but
// never alerts. Returns { jobs, changed }; jobs carry ready-made text.
// A probe is in a maintenance window while the stored end time is
// in the future. Expired windows are inert without any cleanup.
function inMaintenance(p, now) {
  return typeof p.maintenanceUntil === "number" && Number.isFinite(p.maintenanceUntil) && p.maintenanceUntil > now;
}

function collectAlerts(state, checkedDomains) {
  const now = Date.now();
  const jobs = [];
  let changed = false;
  for (const domain of checkedDomains) {
    const p = state.probes.find((x) => x.domain === domain);
    if (!p || p.paused) continue;
    if (!p.alertCooldowns || typeof p.alertCooldowns !== "object") { p.alertCooldowns = { warning: 0, critical: 0 }; changed = true; }
    const cooldowns = p.alertCooldowns;
    // Maintenance window: while it runs, no alert is SENT for this
    // probe — outage, latency or recovery. Streaks and cooldowns
    // are untouched, so a domain still down when the window ends
    // alerts on the next pass, and a recovery inside the window
    // still clears the alerted flag (silently) below.
    const maint = inMaintenance(p, now);
    const healthy = p.status === "online" || p.status === "degraded";
    // An authority-judged verdict names its source in the alert text
    // (plan §3.2 step 3), replacing the consensus note.
    const authorityNote = p.authority && p.authority.startsWith("node:")
      ? " (" + p.authority.slice(5) + "节点判定)"
      : "";
    // Recovery wins over a fresh latency warning in the same round:
    // the probe just came back from an alerted outage.
    if (healthy && p.alerted && (p.consecutiveHealthy || 0) >= RECOVERY_ROUNDS) {
      p.alerted = false;
      p.alertedLevel = null;
      changed = true;
      if (!maint) jobs.push({ level: "recovery", kind: "recovery", domain: p.domain, text: "[域名探针提醒] " + p.domain + ": 已恢复 (" + alertTime(p.lastCheckAt) + ")" });
      continue;
    }
    if (p.status === "offline" && (p.consecutiveFailures || 0) >= ALERT_DEBOUNCE_ROUNDS) {
      if (!maint && now - (cooldowns.critical || 0) >= ALERT_COOLDOWN_MS) {
        cooldowns.critical = now;
        p.alerted = true;
        p.alertedLevel = "critical";
        changed = true;
        const consensusNote = authorityNote || ((p.consensusVoters || 0) > 1
          ? " (多节点共识 " + (p.consensusOffline || 0) + "/" + p.consensusVoters + " 离线)"
          : "");
        jobs.push({ level: "critical", kind: "down", domain: p.domain, text: "[域名探针提醒] " + p.domain + ": 在线 → 离线 (" + (p.failureStage || "?") + " 层: " + (p.lastResult ? p.lastResult.reason : "") + ")" + consensusNote + " (" + alertTime(p.lastCheckAt) + ")" });
      }
      continue;
    }
    if (healthy && p.latencyLevel !== "none" && (p.consecutiveLatencyBreaches || 0) >= LATENCY_DEBOUNCE_ROUNDS) {
      const level = p.latencyLevel;
      if (!maint && now - (cooldowns[level] || 0) >= ALERT_COOLDOWN_MS) {
        cooldowns[level] = now;
        p.alerted = true;
        p.alertedLevel = level;
        changed = true;
        jobs.push({ level, kind: "latency", domain: p.domain, text: "[域名探针提醒] " + p.domain + ": 延迟告警 (" + level + "): " + stageTimingSummary(p.stageTimings) + authorityNote + " (" + alertTime(p.lastCheckAt) + ")" });
      }
    }
  }
  return { jobs, changed };
}

async function sendAlertJobs(settings, jobs) {
  if (!jobs.length) return false;
  for (const job of jobs) await sendAlertText(settings, job.text);
  return true;
}

async function sendAlertText(settings, text) {
  if (settings.type === "webhook" && settings.url) {
    const res = await fetch(settings.url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text }),
    });
    if (!res.ok) throw new Error("Webhook HTTP " + res.status);
    return true;
  }
  if (settings.type === "telegram" && settings.botToken && settings.chatId) {
    const res = await fetch("https://api.telegram.org/bot" + settings.botToken + "/sendMessage", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chat_id: settings.chatId, text }),
    });
    const data = await res.json().catch(() => ({}));
    if (!data.ok) throw new Error("Telegram: " + (data.description || ("HTTP " + res.status)));
    return true;
  }
  return false;
}

// (Replaced by collectAlerts + sendAlertJobs: alerts are debounced,
// so a status transition alone never alerts anymore.)

async function saveBackground(env, background) {
  await dbPut(env, "background", JSON.stringify(background));
}

// ---------- DNS-over-HTTPS ----------

async function fetchJsonWithTimeout(url, headers, timeoutMs) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { headers, signal: ctrl.signal });
    if (!res.ok) throw new Error("HTTP " + res.status);
    return await res.json();
  } finally {
    clearTimeout(t);
  }
}

// Query one record type. Google first, Cloudflare as fallback.
// Returns { status, answers, error, provider } where status is the
// DNS response code (0 = NOERROR, 3 = NXDOMAIN) or null on channel failure.
async function queryDnsType(domain, type) {
  const googleUrl = "https://dns.google/resolve?name=" + encodeURIComponent(domain) + "&type=" + type;
  const cfUrl = "https://cloudflare-dns.com/dns-query?name=" + encodeURIComponent(domain) + "&type=" + type;
  let lastError = null;
  for (const [provider, url, headers] of [
    ["google", googleUrl, { Accept: "application/dns-json" }],
    ["cloudflare", cfUrl, { Accept: "application/dns-json" }],
  ]) {
    try {
      const data = await fetchJsonWithTimeout(url, headers, FETCH_TIMEOUT_MS);
      return {
        status: typeof data.Status === "number" ? data.Status : null,
        answers: Array.isArray(data.Answer) ? data.Answer.map((a) => ({ name: a.name, type: a.type, ttl: a.TTL, data: String(a.data) })) : [],
        error: null,
        provider,
      };
    } catch (err) {
      lastError = err && err.message ? err.message : String(err);
    }
  }
  return { status: null, answers: [], error: lastError || "DNS query failed", provider: null };
}

// ---------- TCP stage (Cloudflare Sockets) ----------
// TCP is proven with a real socket connect to the resolved IP. The
// sockets module is loaded lazily: in runtimes without it (the Node
// harness) the stage reports unavailable instead of failing the round,
// and a later fetch failure is attributed to TLS (see probeDomain).
// The harness injects a fake connect via globalThis.__socketsConnect.
let socketsConnectCache = null;
async function loadSocketsConnect() {
  if (typeof globalThis.__socketsConnect === "function") return globalThis.__socketsConnect;
  if (socketsConnectCache) return socketsConnectCache;
  socketsConnectCache = (async () => {
    try {
      const mod = await import("cloudflare:sockets");
      return typeof mod.connect === "function" ? mod.connect : null;
    } catch {
      return null;
    }
  })();
  return socketsConnectCache;
}

// Try (ip, 443) for the first few resolved IPs, then (first ip, 80):
// the design allows 443 (or 80). Attempts are capped because every
// connect() counts against the invocation's subrequest budget, shared
// by the whole round; a domain with many dead addresses must not burn
// the budget for the probes behind it. Returns the first success, or
// the last error.
async function tcpConnectStage(ips) {
  const connectFn = await loadSocketsConnect();
  if (!connectFn) {
    return { available: false, ok: null, latencyMs: null, port: null, ip: null, error: "TCP sockets unavailable in this runtime" };
  }
  const candidates = ips.slice(0, 3).map((ip) => ({ ip, port: 443 }));
  if (ips.length) candidates.push({ ip: ips[0], port: 80 });
  let lastError = "no candidate";
  let lastMs = null;
  for (const { ip, port } of candidates) {
    const started = Date.now();
    let socket = null;
    try {
      socket = connectFn({ hostname: ip, port });
    } catch (err) {
      const msg = err && err.message ? err.message : String(err);
      if (/not (available|supported|enabled)/i.test(msg) || /proxy request failed/i.test(msg)) {
        return { available: false, ok: null, latencyMs: null, port: null, ip: null, error: msg };
      }
      lastError = msg;
      lastMs = Date.now() - started;
      continue;
    }
    try {
      const timeout = new Promise((_, reject) => setTimeout(() => reject(new Error("TCP connect timeout")), TCP_TIMEOUT_MS));
      await Promise.race([socket.opened, timeout]);
      const ms = Date.now() - started;
      try { socket.close(); } catch { /* ignore */ }
      return { available: true, ok: true, latencyMs: ms, port, ip, error: null };
    } catch (err) {
      lastError = err && err.message ? err.message : String(err);
      lastMs = Date.now() - started;
      try { socket.close(); } catch { /* ignore */ }
      // The egress proxy refused the connection outright (it does not
      // test the target at all, e.g. direct sockets to Cloudflare's
      // own IPs). Retrying the remaining IPs/ports only burns the
      // round's subrequest budget — report unmeasured at once.
      if (/proxy request failed/i.test(lastError)) {
        return { available: false, ok: null, latencyMs: null, port: null, ip: null, error: lastError };
      }
    }
  }
  // The egress proxy refused to attempt the connection at all (e.g.
  // the runtime blocks direct sockets to its own network's IPs):
  // that is "not measured", not a failed TCP handshake. The probe
  // falls through to the fetch stages instead of reporting TCP down.
  if (/proxy request failed/i.test(lastError)) {
    return { available: false, ok: null, latencyMs: null, port: null, ip: null, error: lastError };
  }
  return { available: true, ok: false, latencyMs: lastMs, port: null, ip: null, error: lastError };
}

// ---------- TLS + HTTP stages (fetch) ----------
// fetch resolves when response headers arrive, so its latency is the
// TTFB. A fetch failure after a proven TCP connect is attributed to
// TLS (the Worker runtime exposes no peer certificate, so certDays
// stays null here; the Node version measures it for real).
async function fetchScheme(scheme, domain) {
  const started = Date.now();
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(scheme + "://" + domain + "/", { method: "GET", redirect: "manual", signal: ctrl.signal });
    if (res.body && typeof res.body.cancel === "function") {
      try { await res.body.cancel(); } catch { /* ignore */ }
    }
    clearTimeout(t);
    return { completed: true, statusCode: res.status, ttfbMs: Date.now() - started, error: null };
  } catch (err) {
    clearTimeout(t);
    return { completed: false, statusCode: null, ttfbMs: Date.now() - started, error: err && err.message ? err.message : String(err) };
  }
}

// The Workers free plan allows 50 subrequests per invocation, shared
// by the whole round. Hitting it says nothing about the target — the
// probe simply could not run — so it classifies as unknown (streaks
// freeze, no alert), never as offline.
function isSubrequestLimitError(msg) {
  return /too many subrequests/i.test(String(msg || ""));
}

// Layered judgement (dominpro.md): DNS -> TCP -> TLS -> HTTP, with
// short-circuiting at the first failed stage. A stage failure marks the
// probe offline; latency over a band only degrades it (see
// stageLatencyLevel). The Worker cannot read peer certificates, so
// certDays stays null here; the Node version measures it for real.
// bands is the probe's resolved band table; the latency level and the
// online/degraded verdict are judged against it.
async function probeDomain(domain, bands) {
  const started = Date.now();
  const dnsResults = {};
  await Promise.all(
    DNS_TYPES.map(async (type) => {
      dnsResults[type] = await queryDnsType(domain, type);
    })
  );

  const methods = [];
  const targets = [];
  let anyHit = false;
  let anyNxdomain = false;
  let anyServfail = false;
  let dnsChannelFailed = true; // true only if every type failed at the channel level
  for (const type of DNS_TYPES) {
    const r = dnsResults[type];
    if (r.error === null) {
      dnsChannelFailed = false;
      if (r.status === 3) anyNxdomain = true;
      if (r.status === 2) anyServfail = true;
      for (const a of r.answers) {
        anyHit = true;
        const method = DNS_RECORD_METHODS[a.type];
        if (method && !methods.includes(method)) methods.push(method);
        if (!targets.includes(a.data)) targets.push(a.data);
      }
    }
  }
  // Stable display order regardless of answer order: A, AAAA, CNAME.
  methods.sort((x, y) => ["A", "AAAA", "CNAME"].indexOf(x) - ["A", "AAAA", "CNAME"].indexOf(y));
  const dnsMs = Date.now() - started;

  const ips = [];
  for (const type of DNS_TYPES) {
    const ans = (dnsResults[type] && dnsResults[type].answers) || [];
    for (const a of ans) {
      // Only literal addresses are TCP candidates; a CNAME answer's
      // data is a hostname, not an IP.
      if ((a.type === 1 || a.type === 28) && !ips.includes(a.data)) ips.push(a.data);
    }
  }
  const firstIp = ips.length ? ips[0] : (targets.length ? targets[0] : null);

  const stageTimings = { dnsMs, tcpMs: null, tlsMs: null, ttfbMs: null };
  let status;
  let reason;
  let failureStage = null;
  let httpStatus = null;
  let tcp = null;
  let tls = { ok: null, error: null };
  let http = null;

  const finish = () => ({
    domain,
    status,
    reason,
    failureStage,
    stageTimings,
    certDays: null,
    certExpiring: false,
    latencyLevel: stageLatencyLevel(stageTimings, bands),
    resolutionMethods: methods,
    resolvedIp: firstIp,
    targets: targets.slice(0, 8),
    httpStatus,
    latencyMs: Date.now() - started,
    checkedAt: new Date().toISOString(),
    channels: {
      dns: dnsResults,
      tcp: tcp ? { available: tcp.available, ok: tcp.ok, port: tcp.port, ip: tcp.ip, latencyMs: tcp.latencyMs, error: tcp.error } : null,
      tls: { ok: tls.ok, latencyMs: null, certDays: null, error: tls.error },
      http: http ? { ok: http.completed, scheme: http.scheme, statusCode: http.statusCode, latencyMs: http.ttfbMs, error: http.error } : null,
    },
  });

  // Stage 1: DNS. No A/AAAA/CNAME answer short-circuits everything.
  if (dnsChannelFailed) {
    status = "unknown";
    reason = "DNS channels failed; cannot confirm";
    failureStage = "DNS";
    return finish();
  }
  if (!anyHit) {
    // A query that never ran (subrequest budget spent) proves
    // nothing about the domain; only a clean empty answer does.
    if (DNS_TYPES.some((type) => isSubrequestLimitError(dnsResults[type] && dnsResults[type].error))) {
      status = "unknown";
      reason = "Worker subrequest limit reached; cannot confirm";
      failureStage = "DNS";
      return finish();
    }
    status = "offline";
    reason = anyNxdomain
      ? "NXDOMAIN: no A/AAAA/CNAME record"
      : anyServfail
        ? "SERVFAIL: no A/AAAA/CNAME record"
        : "No A/AAAA/CNAME record";
    failureStage = "DNS";
    return finish();
  }

  // Stage 2: TCP to the resolved IP(s). Only a genuinely attempted
  // and failed connect is TCP down; an unmeasured TCP stage
  // (available === false) falls through to the fetch stages.
  tcp = await tcpConnectStage(ips);
  stageTimings.tcpMs = tcp.latencyMs;
  if (tcp.ok === false && tcp.available !== false) {
    if (isSubrequestLimitError(tcp.error)) {
      status = "unknown";
      reason = "Worker subrequest limit reached; cannot confirm";
      failureStage = "TCP";
      return finish();
    }
    status = "offline";
    reason = "TCP connect failed: " + (tcp.error || "unreachable");
    failureStage = "TCP";
    return finish();
  }

  // Stages 3-4: TLS + HTTP via fetch. When the TCP stage could not run
  // (no sockets in this runtime), a fetch failure is still reported at
  // the TLS stage; when TCP was proven, the attribution is exact.
  if (tcp.port === 80) {
    http = { ...(await fetchScheme("http", domain)), scheme: "http" };
    stageTimings.ttfbMs = http.ttfbMs;
    if (!http.completed) {
      if (isSubrequestLimitError(http.error)) {
        status = "unknown";
        reason = "Worker subrequest limit reached; cannot confirm";
        failureStage = "HTTP";
        return finish();
      }
      status = "offline";
      reason = "HTTP request failed: " + (http.error || "unreachable");
      failureStage = "HTTP";
      return finish();
    }
  } else {
    http = { ...(await fetchScheme("https", domain)), scheme: "https" };
    stageTimings.ttfbMs = http.ttfbMs;
    if (!http.completed) {
      if (isSubrequestLimitError(http.error)) {
        status = "unknown";
        reason = "Worker subrequest limit reached; cannot confirm";
        failureStage = "TLS";
        return finish();
      }
      status = "offline";
      reason = "TLS handshake failed: " + (http.error || "unreachable");
      failureStage = "TLS";
      tls = { ok: false, error: http.error };
      return finish();
    }
    tls = { ok: true, error: null };
  }
  httpStatus = http.statusCode;

  // Stage 4: HTTP status allowlist (200 or explicit 301/302).
  // 429 (rate limited) is not an outage: the server answered, it
  // is throttling this vantage point (e.g. a shared egress IP).
  // It degrades the probe instead of failing it, so a rate limit
  // neither fires an outage alert nor pollutes availability.
  if (http.statusCode === 429) {
    status = "degraded";
    reason = "HTTP status 429 rate limited";
    failureStage = "HTTP";
    return finish();
  }
  if (!HTTP_ALLOWED_STATUSES.includes(http.statusCode)) {
    status = "offline";
    reason = "HTTP status " + http.statusCode + " not allowed";
    failureStage = "HTTP";
    return finish();
  }

  const level = stageLatencyLevel(stageTimings, bands);
  status = level === "none" ? "online" : "degraded";
  const tcpLabel = tcp.available === false ? "TCP n/a" : "TCP " + (tcp.port || "?");
  reason = "Stages passed: DNS " + methods.join("/") + ", " + tcpLabel + ", " + (http.scheme === "https" ? "TLS" : "plain HTTP") + ", HTTP " + http.statusCode;
  if (level !== "none") reason += ", latency " + level;
  return finish();
}

function applyResult(probe, result, consensus) {
  const previous = probe.status;
  probe.status = result.status;
  probe.checkCount += 1;
  probe.lastCheckAt = result.checkedAt;
  probe.resolvedIp = result.resolvedIp;
  probe.resolutionMethods = result.resolutionMethods;
  probe.failureStage = result.failureStage;
  probe.stageTimings = result.stageTimings;
  probe.certDays = result.certDays;
  probe.certExpiring = result.certExpiring === true;
  probe.latencyLevel = result.latencyLevel || "none";
  probe.lastResult = result;
  const lat = result.latencyMs;
  probe.recentLatencyMs = lat;
  probe.averageLatencyMs = probe.averageLatencyMs === null
    ? lat
    : Math.round((probe.averageLatencyMs * (probe.checkCount - 1) + lat) / probe.checkCount);
  probe.history.push(result.status);
  if (probe.history.length > 40) probe.history = probe.history.slice(-40);
  const onlineCount = probe.history.filter((s) => s === "online" || s === "degraded").length;
  probe.availability = probe.history.length ? Math.round((onlineCount / probe.history.length) * 100) : null;
  // Streaks for the debounced alerts (dominpro.md §3), gated by
  // multi-node consensus (phase 2): a confirmed offline round
  // extends the failure streak; a confirmed healthy round resets
  // it; an unknown round (DNS channels failed, cannot confirm)
  // leaves it untouched — and so does a divergent round, where
  // the voters split and the round is inconclusive. In single
  // mode (no fresh node votes) the Worker's own result decides,
  // exactly as before. Latency streaks only count on conclusive
  // passing rounds.
  if (consensus && consensus.mode === "consensus") {
    probe.divergent = consensus.divergent;
    probe.consensusVoters = consensus.voters;
    probe.consensusOffline = consensus.offlineVotes;
    if (consensus.confirmedOffline) {
      probe.consecutiveFailures = (probe.consecutiveFailures || 0) + 1;
      probe.consecutiveHealthy = 0;
      probe.consecutiveLatencyBreaches = 0;
    } else if (consensus.confirmedHealthy) {
      probe.consecutiveFailures = 0;
      probe.consecutiveHealthy = (probe.consecutiveHealthy || 0) + 1;
      probe.consecutiveLatencyBreaches = probe.latencyLevel === "none"
        ? 0
        : (probe.consecutiveLatencyBreaches || 0) + 1;
    }
    // Divergent: all streaks paused, untouched.
  } else {
    probe.divergent = false;
    probe.consensusVoters = 0;
    probe.consensusOffline = 0;
    if (result.status === "offline") {
      probe.consecutiveFailures = (probe.consecutiveFailures || 0) + 1;
      probe.consecutiveHealthy = 0;
      probe.consecutiveLatencyBreaches = 0;
    } else if (result.status === "online" || result.status === "degraded") {
      probe.consecutiveFailures = 0;
      probe.consecutiveHealthy = (probe.consecutiveHealthy || 0) + 1;
      probe.consecutiveLatencyBreaches = probe.latencyLevel === "none"
        ? 0
        : (probe.consecutiveLatencyBreaches || 0) + 1;
    } else {
      probe.consecutiveHealthy = 0;
      probe.consecutiveLatencyBreaches = 0;
    }
  }
  if (previous !== result.status) {
    return { domain: probe.domain, from: previous, to: result.status, at: result.checkedAt, stage: result.failureStage, reason: result.reason };
  }
  return null;
}

async function runProbeRound(state, domains) {
  const targets = (domains && domains.length ? domains : state.probes.filter((p) => !p.paused).map((p) => p.domain))
    .map((d) => state.probes.find((p) => p.domain === d))
    .filter(Boolean)
    .filter((p) => !p.paused);
  // Pure results only: nothing is applied to state.probes here, so
  // the caller can merge them onto a freshly loaded snapshot. And
  // each probe is isolated: an unexpected throw in one probe is
  // recorded as "unknown" (the same semantics as a failed DNS
  // channel) instead of killing the whole round after the clock
  // was already stamped — a round whose results vanish while the
  // countdown marches on.
  const pairs = await Promise.all(targets.map(async (probe) => {
    const t0 = Date.now();
    try {
      const result = await probeDomain(probe.domain, resolveLatencyBands(probe));
      return { domain: probe.domain, result };
    } catch (err) {
      return { domain: probe.domain, result: {
        domain: probe.domain,
        status: "unknown",
        reason: "Probe error: " + (err && err.message ? err.message : String(err)),
        failureStage: null,
        stageTimings: { dnsMs: null, tcpMs: null, tlsMs: null, ttfbMs: null },
        certDays: null,
        certExpiring: false,
        latencyLevel: "none",
        resolutionMethods: [],
        resolvedIp: null,
        targets: [],
        httpStatus: null,
        latencyMs: Date.now() - t0,
        checkedAt: new Date().toISOString(),
        channels: { dns: null, tcp: null, tls: null, http: null },
      } };
    }
  }));
  return { pairs };
}

// Apply one round's pure results to a probe list, skipping probes
// that are paused in that list. nodeReports (fresh or stale, the
// verdict filters by age) feed the per-probe consensus verdict.
// Returns the status-transition events.
// Map a node's report result onto the probe-result shape the card,
// history, stats and streaks consume (plan §3.2 step 3). The verdict
// decides status, latency, failure stage and reason; the DNS facts
// (resolved address, methods, targets, channels) come from the
// Worker's own probe of the same round — resolution is not the
// verdict, and the evidence is labelled as such on the card.
function verdictResult(domain, verdict, evidence, bands) {
  // The verdict decides the status — except for a latency-only
  // verdict (online/degraded with no failed stage), where the
  // timings are re-judged against this probe's own bands. That keeps
  // one band table authoritative even when the reporting node still
  // runs older code with the global bounds: a node that calls a slow
  // probe degraded under the global bands must not override the
  // probe's own looser bounds, and vice versa. Verdicts with a failed
  // stage (including HTTP 429, failureStage "HTTP") keep the node's
  // status verbatim.
  const level = stageLatencyLevel(verdict.stageTimings, bands);
  let status = verdict.status;
  let reason = verdict.reason;
  if ((status === "online" || status === "degraded") && !verdict.failureStage) {
    status = level === "none" ? "online" : "degraded";
    if (level === "none") reason = String(reason).replace(/, latency (warning|critical)$/, "");
  }
  return {
    domain,
    status,
    reason,
    failureStage: verdict.failureStage,
    stageTimings: verdict.stageTimings || null,
    latencyMs: verdict.latencyMs,
    latencyLevel: level,
    checkedAt: verdict.checkedAt,
    certDays: null,
    certExpiring: false,
    resolvedIp: evidence ? evidence.resolvedIp : null,
    resolutionMethods: evidence ? evidence.resolutionMethods : [],
    targets: evidence ? (evidence.targets || []) : [],
    channels: evidence ? (evidence.channels || null) : null,
    httpStatus: null,
    authoritySource: "node",
  };
}

// A stale-authority round (plan §3.2 step 4): the verdict is unknown,
// the streaks/history/check count freeze, and the Worker's own result
// — even an online one — must not take over. Only the status, the
// synthetic reason and the evidence pointer move.
function applyStaleAuthority(probe, evidence, resolution) {
  const previous = probe.status;
  probe.status = "unknown";
  probe.authority = "none-stale";
  probe.authorityNode = resolution.nodeId || null;
  probe.authorityStaleMs = resolution.ageMs;
  probe.workerEvidence = evidence || null;
  probe.divergent = false;
  probe.consensusVoters = 0;
  probe.consensusOffline = 0;
  probe.failureStage = null;
  probe.stageTimings = null;
  probe.latencyLevel = "none";
  probe.lastCheckAt = evidence ? evidence.checkedAt : probe.lastCheckAt;
  probe.lastResult = {
    domain: probe.domain,
    status: "unknown",
    reason: resolution.noVerdict
      ? "Authority node reported no verdict for this domain: " + resolution.nodeId
      : "Authority node unreachable: " + resolution.nodeId,
    failureStage: null,
    stageTimings: null,
    latencyMs: null,
    latencyLevel: "none",
    checkedAt: evidence ? evidence.checkedAt : new Date().toISOString(),
    certDays: null,
    certExpiring: false,
    resolvedIp: evidence ? evidence.resolvedIp : null,
    resolutionMethods: evidence ? evidence.resolutionMethods : [],
    targets: evidence ? (evidence.targets || []) : [],
    channels: evidence ? (evidence.channels || null) : null,
    httpStatus: null,
    authoritySource: "none-stale",
  };
  if (previous !== "unknown") {
    return { domain: probe.domain, from: previous, to: "unknown", at: probe.lastResult.checkedAt, stage: null, reason: probe.lastResult.reason };
  }
  return null;
}

function applyRoundResults(probes, pairs, nodeReports, authorityConfig) {
  const events = [];
  const now = Date.now();
  for (const pair of pairs) {
    const { domain, result } = pair;
    const probe = probes.find((p) => p.domain === domain);
    if (!probe || probe.paused) continue;
    const resolution = resolveAuthority(domain, authorityConfig, nodeReports, now);
    if (resolution.source === "none-stale") {
      // The whole round's accumulation is skipped for this domain:
      // the pair carries the synthetic unknown result, which the
      // daily-stats pass already ignores, and no history or streak
      // entry is written.
      probe.authorityNode = resolution.nodeId || null;
      const ev = applyStaleAuthority(probe, result, resolution);
      pair.result = probe.lastResult;
      if (ev) events.push(ev);
      continue;
    }
    if (resolution.source !== "worker") {
      pair.result = verdictResult(domain, resolution.verdict, result, resolveLatencyBands(probe));
      pair.workerResult = result;
      const ev = applyResult(probe, pair.result, null);
      probe.authority = resolution.source;
      probe.authorityNode = resolution.nodeId || null;
      probe.authorityStaleMs = null;
      probe.workerEvidence = result;
      if (ev) events.push(ev);
      continue;
    }
    probe.authority = "worker";
    probe.authorityNode = null;
    probe.authorityStaleMs = null;
    probe.workerEvidence = null;
    const consensus = consensusFor(domain, result.status, nodeReports, now);
    const finalResult = consensusFinalResult(result, consensus);
    pair.result = finalResult;
    // A consensus-healthy card counts as a healthy round for the
    // streaks (recovery included) even when the vote split; the
    // divergent tag still shows the split. Offline-majority rounds
    // already carry confirmedOffline from the vote math.
    const streakConsensus = consensus && finalResult !== result && finalResult.status !== "offline"
      ? { ...consensus, confirmedHealthy: true, confirmedOffline: false }
      : consensus;
    const ev = applyResult(probe, finalResult, streakConsensus);
    if (ev) events.push(ev);
  }
  return events;
}

// Compare-and-swap save of the probes row: the write lands only if
// the row still holds the exact snapshot the results were applied
// to. A concurrent writer (another trigger, a pause/order click,
// the alert pass) makes the CAS fail instead of being silently
// overwritten, and the caller reloads and re-applies.
async function casSaveProbes(env, expectedRaw, probes) {
  if (!env.PROBE_DB || expectedRaw === null) {
    await saveProbes(env, probes);
    return true;
  }
  try {
    const res = await env.PROBE_DB.prepare(
      "UPDATE kv_store SET value = ?1 WHERE key = ?2 AND value = ?3"
    ).bind(JSON.stringify(probes), "probes", expectedRaw).run();
    const changes = res && res.meta ? res.meta.changes : 1;
    return changes !== 0;
  } catch {
    return false;
  }
}

// Release the round claim so the next trigger can claim a round
// immediately (used when rolling back a failed round).
async function releaseRound(env) {
  if (!env.PROBE_DB) return;
  try { await dbPut(env, "round-claim", "0"); } catch { /* ignore */ }
}

// One round scheduler for every trigger (page timer, manual button,
// Cron). A non-forced round runs only when the configured interval
// has elapsed since the last FULL round, and only the trigger that
// wins the atomic claim actually probes, so page polling and the
// 1-minute Cron can never double-count or lose a round, and the
// server-published nextRoundAt always matches reality. Forced
// rounds (manual check buttons, first check after adding a probe)
// always run. Note the Cron is the only trigger with no page open,
// and Cron Triggers cannot fire more often than once a minute, so
// sub-minute intervals only hold while a page is open.
function lastRoundMs(state) {
  let latest = 0;
  for (const p of state.probes) {
    const t = p.lastCheckAt ? Date.parse(p.lastCheckAt) : 0;
    if (t > latest) latest = t;
  }
  return latest;
}

// The round clock counts FULL rounds only: a single-probe check
// updates that probe's lastCheckAt but must not reset the global
// countdown or delay the next full round. lastFullRoundAt is a
// dedicated D1 row; when absent (older installs) it falls back to
// the newest per-probe check time.
function lastFullRoundMs(state) {
  const t = state.lastFullRoundAt ? Date.parse(state.lastFullRoundAt) : NaN;
  return Number.isFinite(t) ? t : lastRoundMs(state);
}

// Atomic round claim: only one trigger (a page tick or the Cron)
// may run a given due round. The conditional upsert serializes
// concurrent isolates — the loser returns skipped WITHOUT saving,
// so two triggers racing the same due moment can never lose one
// round's checkCount increments to last-write-wins. A claim ages
// out after one interval, so a crashed round blocks at most one.
async function claimRound(env, now, intervalMs) {
  if (!env.PROBE_DB) return true;
  try {
    const res = await env.PROBE_DB.prepare(
      "INSERT INTO kv_store (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value WHERE CAST(kv_store.value AS INTEGER) <= ?3"
    ).bind("round-claim", String(now), String(now - intervalMs)).run();
    const changes = res && res.meta ? res.meta.changes : 1;
    return changes !== 0;
  } catch {
    return true;
  }
}

// Daily history stats (7/30-day availability + latency charts).
// One small aggregate row per probe per day (Asia/Shanghai):
//   daily:<domain>:<YYYY-MM-DD> -> {checks, up, sumMs, samples,
//     stages: {dnsMs: {sum, n}, tcpMs: {sum, n}, tlsMs: {sum, n},
//     ttfbMs: {sum, n}}}
// "up" means the round's status was online or degraded, the same
// definition as the online stat card and the last-40 availability.
// Unknown rounds are inconclusive and count for neither side.
// The stage sums accumulate the final result's stageTimings (the
// verdict's timings for authority-judged domains, the Worker's own
// otherwise), skipping unmeasured stages (null), so the per-stage
// trend chart shows daily averages per measured stage only. Rows
// written before stages existed sanitize to zeroed stage sums and
// read back as null averages. Rows are kept 35 days (30-day views
// plus a margin); older rows are pruned once a day by scheduled().
const STAGE_KEYS = ["dnsMs", "tcpMs", "tlsMs", "ttfbMs"];

function stageAverages(stages) {
  const out = {};
  for (const key of STAGE_KEYS) {
    const st = stages && stages[key];
    const n = st && typeof st.n === "number" && Number.isFinite(st.n) ? st.n : 0;
    out[key] = n ? Math.round(st.sum / n) : null;
  }
  return out;
}
function dateKeyDaysAgo(n) {
  return new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Shanghai", year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date(Date.now() - n * 86400000));
}

function sanitizeDailyRec(raw) {
  const r = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  const num = (v) => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : 0);
  const stage = (v) => ({ sum: num(v && v.sum), n: Math.floor(num(v && v.n)) });
  const stages = r.stages && typeof r.stages === "object" ? r.stages : {};
  const out = { checks: num(r.checks), up: num(r.up), sumMs: num(r.sumMs), samples: num(r.samples), stages: {} };
  for (const key of STAGE_KEYS) out.stages[key] = stage(stages[key]);
  return out;
}

async function recordDailyStats(env, pairs, probes) {
  // Best-effort: a stats failure must never fail the round that
  // just saved. Rounds are claim-serialized, so a plain
  // read-modify-write here can at worst lose one increment in a
  // rare overlap — a sub-0.1% error on a multi-day percentage.
  try {
    const date = todayKey();
    for (const { domain, result } of pairs) {
      const probe = probes.find((p) => p.domain === domain);
      if (!probe || probe.paused) continue;
      if (!result || result.status === "unknown") continue;
      const key = "daily:" + domain + ":" + date;
      const up = result.status === "online" || result.status === "degraded" ? 1 : 0;
      const lat = typeof result.latencyMs === "number" && Number.isFinite(result.latencyMs) ? result.latencyMs : null;
      let rec = sanitizeDailyRec({});
      try {
        const row = await env.PROBE_DB.prepare("SELECT value FROM kv_store WHERE key = ?1").bind(key).first();
        if (row && typeof row.value === "string") rec = sanitizeDailyRec(JSON.parse(row.value));
      } catch { /* a corrupt row restarts the day's aggregate */ }
      rec.checks += 1;
      rec.up += up;
      if (lat !== null) { rec.sumMs += lat; rec.samples += 1; }
      const tm = result.stageTimings;
      if (tm && typeof tm === "object") {
        for (const key of STAGE_KEYS) {
          const v = tm[key];
          if (typeof v === "number" && Number.isFinite(v) && v >= 0) { rec.stages[key].sum += v; rec.stages[key].n += 1; }
        }
      }
      await dbPut(env, key, JSON.stringify(rec));
    }
  } catch { /* stats are best-effort */ }
}

async function readDailyStats(env, domain, days) {
  const dates = [];
  for (let i = days - 1; i >= 0; i--) dates.push(dateKeyDaysAgo(i));
  const rows = await Promise.all(dates.map(async (date) => {
    try {
      const row = await env.PROBE_DB.prepare("SELECT value FROM kv_store WHERE key = ?1").bind("daily:" + domain + ":" + date).first();
      if (row && typeof row.value === "string") {
        const rec = sanitizeDailyRec(JSON.parse(row.value));
        return { date, ...rec };
      }
    } catch { /* fall through to the empty day */ }
    return { date, ...sanitizeDailyRec({}) };
  }));
  return rows;
}

async function pruneDailyStats(env) {
  try {
    const today = todayKey();
    const marker = await env.PROBE_DB.prepare("SELECT value FROM kv_store WHERE key = ?1").bind("stats-pruned-date").first();
    if (marker && marker.value === today) return;
    const cutoff = dateKeyDaysAgo(35);
    const all = await env.PROBE_DB.prepare("SELECT key FROM kv_store WHERE key >= 'daily:' AND key < 'daily;'").all();
    const keys = ((all && all.results) || []).map((r) => r.key).filter((k) => typeof k === "string" && k.startsWith("daily:"));
    for (const k of keys) {
      if (k.slice(k.lastIndexOf(":") + 1) < cutoff) await dbDelete(env, k);
    }
    await dbPut(env, "stats-pruned-date", today);
  } catch { /* pruning is best-effort */ }
}

async function runDueRound(env, state, domains, force) {
  const fullRound = !domains;
  if (!force && Date.now() - lastFullRoundMs(state) < state.pollIntervalMs) {
    return { results: [], events: [], skipped: true, probes: state.probes, groupIndex: null, groupCount: 1 };
  }
  const startIso = new Date().toISOString();
  if (!force) {
    const claimed = await claimRound(env, Date.now(), state.pollIntervalMs);
    if (!claimed) return { results: [], events: [], skipped: true, probes: state.probes, groupIndex: null, groupCount: 1 };
  }
  // Split rounds: a full round probes one group of active domains
  // (see PROBE_GROUP_SIZE) and rotates. The index advances only
  // after the round saves, so a failed round retries the same group.
  // Single-probe checks never touch the rotation.
  let groupIndex = null;
  let groupCount = 1;
  let roundDomains = domains;
  if (fullRound) {
    const groups = splitProbeGroups(state.probes.filter((p) => !p.paused).map((p) => p.domain));
    groupCount = groups.length;
    groupIndex = ((state.roundGroup || 0) % groupCount + groupCount) % groupCount;
    roundDomains = groups[groupIndex];
  }
  const prevLastFull = state.lastFullRoundAt || null;
  // Declared outside the try: the catch block below reads it to
  // decide whether the clock may be rolled back.
  let saved = false;
  // The full-round clock is stamped at the round's START: the
  // interval is the period between round starts, so the countdown
  // (start + interval) never sits at 0 while a slow round is still
  // running, and rounds start on the interval even when probing
  // takes seconds. Single-probe checks never touch this clock.
  // If the round then fails, the stamp is rolled back below, so a
  // failed round never consumes its interval.
  if (fullRound) {
    state.lastFullRoundAt = startIso;
    await saveLastFullRoundAt(env, startIso);
  }
  try {
    const { pairs } = await runProbeRound(state, roundDomains);
    // Fresh node reports for this round's consensus verdicts.
    // Best-effort: a failed read falls back to single mode rather
    // than failing the round.
    let nodeReports = [];
    try { if (env.PROBE_DB) nodeReports = await readNodeReports(env); } catch { nodeReports = []; }
    // Merge the results onto a freshly loaded snapshot and save
    // with compare-and-swap: the round's snapshot predates seconds
    // of probing, and any writer that landed in between (another
    // trigger, a pause/order click, the alert pass) must survive.
    // On conflict, reload and re-apply; the events row is
    // append-only with id dedup, so saving the fresh list is safe.
    let applied = null;
    for (let attempt = 0; attempt < 3 && !applied; attempt++) {
      const fresh = await loadState(env, { skipBackgroundChunks: true });
      const events = applyRoundResults(fresh.probes, pairs, nodeReports, fresh.authorityConfig);
      if (await casSaveProbes(env, fresh.probesRaw, fresh.probes)) {
        saved = true;
        const merged = appendEvents(fresh, events);
        if (merged.length) await saveEvents(env, fresh.events);
        applied = { probes: fresh.probes, events };
        await recordDailyStats(env, pairs, fresh.probes);
      }
    }
    if (!applied) throw new Error("probe results could not be saved after retries");
    if (fullRound && groupCount > 1) {
      // Advance the rotation for the next round. Best-effort: a
      // failed write just repeats this group once.
      state.roundGroup = groupIndex + 1;
      try { await dbPut(env, "round-group", String(state.roundGroup)); } catch { /* ignore */ }
    }
    return { results: pairs.map((pr) => pr.result), events: applied.events, skipped: false, probes: applied.probes, groupIndex, groupCount };
  } catch (e) {
    // A failed round must not consume its interval: restore the
    // clock and release the claim so the next trigger retries
    // immediately, instead of the countdown marching on for a full
    // interval while the check counts stand still. If the results
    // already landed, the round is consistent as-is: rolling back
    // then would double-count it on retry.
    if (fullRound && !saved) {
      state.lastFullRoundAt = prevLastFull;
      try {
        if (prevLastFull) await saveLastFullRoundAt(env, prevLastFull);
        else await dbDelete(env, "last-full-round-at");
      } catch { /* ignore */ }
      await releaseRound(env);
    }
    throw e;
  }
}

function publicProbe(p) {
  return {
    domain: p.domain,
    paused: p.paused,
    status: p.status,
    availability: p.availability,
    recentLatencyMs: p.recentLatencyMs,
    averageLatencyMs: p.averageLatencyMs,
    checkCount: p.checkCount,
    lastCheckAt: p.lastCheckAt,
    resolvedIp: p.resolvedIp,
    resolutionMethods: p.resolutionMethods,
    consecutiveFailures: p.consecutiveFailures,
    divergent: p.divergent === true,
    consensusVoters: p.consensusVoters || 0,
    consensusOffline: p.consensusOffline || 0,
    authority: p.authority || "worker",
    authorityNode: p.authorityNode || null,
    authorityStaleMs: p.authorityStaleMs != null ? p.authorityStaleMs : null,
    workerEvidence: p.workerEvidence || null,
    latencyBands: p.latencyBands || null,
    maintenanceUntil: typeof p.maintenanceUntil === "number" ? p.maintenanceUntil : null,
    failureStage: p.failureStage || null,
    stageTimings: p.stageTimings || null,
    certDays: p.certDays != null ? p.certDays : null,
    certExpiring: p.certExpiring === true,
    latencyLevel: p.latencyLevel || "none",
    history: p.history,
    lastResult: p.lastResult,
  };
}

function publicProbes(state) {
  return state.probes.map(publicProbe);
}

// ---------- Background handling (no Buffer; Uint8Array + atob/btoa) ----------

function imageMimeFromBytes(bytes) {
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return "image/jpeg";
  if (bytes.length >= 8 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) return "image/png";
  // RIFF....WEBP
  if (bytes.length >= 12 && bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 && bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50) return "image/webp";
  return null;
}

function bytesToBase64(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function base64ToBytes(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function setBackgroundFromUrl(state, urlString) {
  let url;
  try {
    url = new URL(urlString);
  } catch {
    throw new Error("Invalid URL");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error("Only http/https URLs are allowed");
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 15000);
  let res;
  try {
    res = await fetch(url, { redirect: "follow", signal: ctrl.signal });
  } finally {
    clearTimeout(t);
  }
  if (!res.ok) throw new Error("Image download failed: HTTP " + res.status);
  const bytes = new Uint8Array(await res.arrayBuffer());
  if (bytes.length > MAX_IMAGE_BYTES) throw new Error("Image is larger than 10MB");
  // Validate by magic bytes, as in the Node version's primary check.
  const mime = imageMimeFromBytes(bytes);
  if (!mime || !["image/jpeg", "image/png", "image/webp"].includes(mime)) throw new Error("Not a JPG/PNG/WebP image");
  state.background = {
    imageUrl: "data:" + mime + ";base64," + bytesToBase64(bytes),
    sourceUrl: urlString,
    brightness: state.background.brightness,
    isCustom: true,
  };
  return state.background;
}

function backgroundResponse(state) {
  const background = state.background;
  const fallback = state.defaultBackground || DEFAULT_BACKGROUND_URL;
  return {
    imageUrl: background.isCustom ? background.imageUrl : fallback,
    sourceUrl: background.sourceUrl,
    brightness: background.brightness,
    isCustom: background.isCustom,
    defaultUrl: fallback,
  };
}

// ---------- Public status page + badge (Worker only) ----------
// /status is a read-only page: it only GETs /api/probes and
// /api/background, and contains no password UI, no add/pause/delete
// controls and no settings forms, so it is safe to share. /badge.svg
// is a small shields-style SVG for READMEs and dashboards; both are
// public and need no password. ?domain= filters to one probe,
// ?label= overrides the badge's left-hand text, ?lang=en switches the
// status page to English.

function escXml(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" }[c]));
}

function badgeSvg(label, value, color) {
  const charW = 6.7;
  const labelW = Math.round(String(label).length * charW) + 10;
  const valueW = Math.round(String(value).length * charW) + 10;
  const w = labelW + valueW;
  const lx = (labelW / 2).toFixed(1);
  const vx = (labelW + valueW / 2).toFixed(1);
  return '<svg xmlns="http://www.w3.org/2000/svg" width="' + w + '" height="20" role="img" aria-label="' + escXml(label) + ": " + escXml(value) + '">' +
    '<clipPath id="r"><rect width="' + w + '" height="20" rx="3"/></clipPath>' +
    '<g clip-path="url(#r)"><rect width="' + labelW + '" height="20" fill="#555"/><rect x="' + labelW + '" width="' + valueW + '" height="20" fill="' + color + '"/></g>' +
    '<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11"><text x="' + lx + '" y="14" text-anchor="middle">' + escXml(label) + '</text>' +
    '<text x="' + vx + '" y="14" text-anchor="middle">' + escXml(value) + '</text></g></svg>';
}

function badgeResponse(state, params) {
  const labelParam = params.get("label");
  const domain = params.get("domain");
  let label, value, color;
  if (domain) {
    const p = state.probes.find((x) => x.domain === domain.toLowerCase());
    label = labelParam || domain;
    if (!p) { value = "not found"; color = "#9ba1a6"; }
    else {
      value = p.status;
      color = { online: "#4c1", degraded: "#dfb317", offline: "#e05d44", unknown: "#9ba1a6" }[p.status] || "#9ba1a6";
    }
  } else {
    label = labelParam || "status";
    const total = state.probes.length;
    const offline = state.probes.filter((p) => p.status === "offline").length;
    const degraded = state.probes.filter((p) => p.status === "degraded").length;
    const unknown = state.probes.filter((p) => p.status === "unknown").length;
    const online = state.probes.filter((p) => p.status === "online").length;
    if (total === 0) { value = "no probes"; color = "#9ba1a6"; }
    else if (offline > 0) { value = offline + " offline"; color = "#e05d44"; }
    else if (degraded > 0) { value = degraded + " degraded"; color = "#dfb317"; }
    else if (unknown > 0) { value = unknown + " unknown"; color = "#9ba1a6"; }
    else { value = online + "/" + total + " online"; color = "#4c1"; }
  }
  return new Response(badgeSvg(label, value, color), {
    headers: Object.assign({ "Content-Type": "image/svg+xml; charset=utf-8", "Cache-Control": "public, max-age=60" }, SECURITY_HEADERS),
  });
}

// Self-contained read-only status page. All data comes from the open
// GET endpoints, refreshed every 30 s. The inline script uses only
// string concatenation (no nested template literals) so this whole
// page can live in one template literal in worker.js.
const STATUS_HTML = '<!DOCTYPE html>\n' +
'<html lang="zh-CN">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n' +
'<meta name="robots" content="noindex,nofollow">\n<title>域名探针状态</title>\n<style>\n' +
'* { box-sizing: border-box; }\nhtml { font-size: 12px; }\nhtml, body { margin: 0; padding: 0; overflow-x: clip; }\n' +
'body { font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; color: #334155; background: #dbe4ee; min-height: 100vh; }\n' +
'#backdrop { position: fixed; inset: 0; z-index: 0; overflow: hidden; background: linear-gradient(135deg, #e8eef5, #dbe4ee 55%, #cfd8e6); }\n' +
'#backdrop img { width: 100%; height: 100%; object-fit: cover; display: block; }\n' +
'main { position: relative; z-index: 10; max-width: 720px; margin: 0 auto; padding: 12px; }\n' +
'h1 { color: #fff; margin: 4px 0 8px; font-size: 1.857rem; text-shadow: 0 1px 10px rgba(30,41,59,.35); }\n' +
'.header-row { display: flex; justify-content: space-between; align-items: center; gap: 12px; }\n' +
'button { border: 1px solid #d1d5db; border-radius: 8px; padding: 5px 12px; background: rgba(255,255,255,.9); color: #334155; cursor: pointer; min-height: 30px; font: inherit; }\n' +
'.glass { background: rgba(255,255,255,.55); backdrop-filter: blur(20px) saturate(170%); border: 1px solid rgba(255,255,255,.8); border-radius: 16px; box-shadow: 0 8px 24px rgba(31,41,55,.13); }\n' +
'.summary { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 8px; margin-bottom: 8px; }\n' +
'.stat { padding: 10px; }\n.stat.offline { border: 2px solid #ef4444; }\n.stat .label { font-size: 0.929rem; color: #4b5563; margin-bottom: 4px; }\n' +
'.dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; flex: none; }\n' +
'.dot.blue { background: #3b82f6; } .dot.green { background: #22c55e; } .dot.red { background: #ef4444; } .dot.amber { background: #f59e0b; } .dot.grey { background: #9ca3af; }\n' +
'.stat .num { font-size: 2.143rem; font-weight: 800; display: flex; align-items: center; gap: 8px; }\n.stat .num .dot { width: 12px; height: 12px; }\n' +
'.statusbar { padding: 8px 12px; margin-bottom: 8px; font-size: 1rem; }\n' +
'#grid { display: grid; grid-template-columns: 1fr; gap: 8px; }\n' +
'.card { padding: 12px; word-break: break-word; }\n.card-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; }\n' +
'.card h2 { margin: 0; font-size: 1.357rem; word-break: break-all; }\n' +
'.badge { display: inline-block; border-radius: 999px; padding: 4px 10px; font-size: 0.929rem; font-weight: 700; }\n' +
'.badge.online { background: rgba(220,252,231,.92); color: #166534; } .badge.degraded { background: rgba(254,243,199,.92); color: #92400e; }\n' +
'.badge.offline { background: rgba(254,226,226,.92); color: #991b1b; } .badge.unknown { background: rgba(229,231,235,.92); color: #374151; } .badge.maint { background: rgba(229,231,235,.92); color: #374151; }\n' +
'.reason { font-size: 1rem; color: #374151; line-height: 1.6; margin-bottom: 6px; }\n' +
'.ip-line { font-size: 0.929rem; color: #4b5563; margin-bottom: 6px; word-break: break-all; }\n' +
'.stage-line { font-size: 0.929rem; color: #4b5563; margin-bottom: 6px; word-break: break-all; }\n' +
'.method { display: inline-block; border-radius: 999px; padding: 3px 9px; font-size: 0.857rem; background: rgba(236,253,245,.9); color: #065f46; border: 1px solid rgba(167,243,208,.9); margin: 2px 4px 2px 0; }\n' +
'.history { display: flex; gap: 3px; margin-top: 6px; flex-wrap: wrap; }\n.history span { flex: 1 1 0; min-width: 4px; height: 24px; border-radius: 3px; background: #d1d5db; }\n' +
'.history span.online { background: #22c55e; } .history span.degraded { background: #f59e0b; } .history span.offline { background: #ef4444; } .history span.unknown { background: #9ca3af; }\n' +
'.meta-line { font-size: 1rem; color: #4b5563; margin-top: 8px; }\n' +
'footer { color: rgba(255,255,255,.85); font-size: 0.929rem; margin: 8px 2px; }\nfooter a { color: #fff; }\n' +
'@media (min-width: 768px) { main { max-width: 960px; padding: 16px; } #grid { grid-template-columns: 1fr 1fr; } }\n' +
'</style>\n</head>\n<body>\n<div id="backdrop"><img id="backdropImg" alt=""></div>\n<main>\n' +
'<div class="header-row"><h1 id="pageTitle">域名探针状态</h1><button id="langBtn" type="button">English</button></div>\n' +
'<section class="summary"><div class="glass stat"><div class="label" id="totalLabel">服务器总数</div><div class="num"><span class="dot blue"></span><span id="statTotal">0</span></div></div>\n' +
'<div class="glass stat"><div class="label" id="onlineLabel">在线服务器</div><div class="num"><span class="dot green"></span><span id="statOnline">0</span></div></div>\n' +
'<div class="glass stat offline"><div class="label" id="offlineLabel">离线服务器</div><div class="num"><span class="dot red"></span><span id="statOffline">0</span></div></div></section>\n' +
'<div class="glass statusbar"><span id="statusText"></span></div>\n<section id="grid"></section>\n' +
'<footer><span id="footerText"></span> <a href="/" id="adminLink">管理后台</a></footer>\n</main>\n<script>\n' +
'var I18N = { zh: { title: "域名探针状态", total: "服务器总数", online: "在线服务器", offline: "离线服务器", updated: "更新于", onlineS: "在线", degradedS: "降级", offlineS: "离线", unknownS: "未知", availability: "可用率", latency: "延迟", checks: "检测次数", lastCheck: "上次检测", resolvedIp: "解析 IP", methods: "解析方式", record: "记录", resolvable: "可解析", resolvedTo: "解析到", etcAddresses: "等 {n} 个地址", noData: "暂无数据", notFound: "没有找到这个域名。", footer: "只读状态页，30 秒自动刷新。", refresh: "刷新", stageFailed: "失败于 {stage} 层", certLeft: "证书剩 {n} 天", certExpiring: "证书即将过期", stagesPassed: "四层全部通过", maint: "维护中" },\n' +
'en: { title: "Domain Probe Status", total: "Total servers", online: "Online servers", offline: "Offline servers", updated: "Updated", onlineS: "Online", degradedS: "Degraded", offlineS: "Offline", unknownS: "Unknown", availability: "Availability", latency: "Latency", checks: "Checks", lastCheck: "Last check", resolvedIp: "Resolved IP", methods: "Resolution methods", record: "record", resolvable: "Resolvable", resolvedTo: "Resolved to", etcAddresses: "({n} addresses)", noData: "No data yet", notFound: "Domain not found.", footer: "Read-only status page, auto-refreshes every 30 seconds.", refresh: "Refresh", stageFailed: "Failed at the {stage} stage", certLeft: "Certificate expires in {n} days", certExpiring: "Certificate expiring soon", stagesPassed: "All stages passed", maint: "Maintenance" } };\n' +
'var params = new URLSearchParams(location.search);\nvar lang = params.get("lang") === "en" ? "en" : (params.get("lang") === "zh" ? "zh" : "zh");\n' +
'try { var saved = localStorage.getItem("probe-lang"); if (!params.get("lang") && (saved === "zh" || saved === "en")) lang = saved; } catch (e) {}\n' +
'var domainFilter = params.get("domain") || "";\nfunction t(k) { return (I18N[lang] && I18N[lang][k]) || I18N.en[k] || k; }\n' +
'function esc(s) { return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/\'/g, "&#39;"); }\n' +
'function isDigits(s) { if (!s) return false; for (var j = 0; j < s.length; j++) { var c = s.charCodeAt(j); if (c < 48 || c > 57) return false; } return true; } function maskIp(ip) { if (!ip || typeof ip !== "string") return ip; var p4 = ip.split("."); var is4 = p4.length === 4; for (var i = 0; i < p4.length; i++) { if (!isDigits(p4[i])) is4 = false; } if (is4) { return p4.map(function (g, i) { return (i === 1 || i === 2) ? "*".repeat(g.length) : g; }).join("."); } if (ip.indexOf(":") !== -1) { var parts = ip.split(":"); var first = -1, last = -1; for (var k = 0; k < parts.length; k++) { if (parts[k] !== "") { if (first === -1) first = k; last = k; } } if (first !== -1 && last > first) { return parts.map(function (p, i) { return (p !== "" && i !== first && i !== last) ? "*".repeat(p.length) : p; }).join(":"); } } return ip; }\n' +
'function dot(s) { return { online: "green", degraded: "amber", offline: "red", unknown: "grey" }[s] || "grey"; }\n' +
'function label(s) { return { online: t("onlineS"), degraded: t("degradedS"), offline: t("offlineS"), unknown: t("unknownS") }[s] || s; }\n' +
'function fmtTime(iso) { var d = new Date(iso); if (isNaN(d)) return "—"; function p(n) { return String(n).padStart(2, "0"); } return p(d.getHours()) + ":" + p(d.getMinutes()) + ":" + p(d.getSeconds()); }\n' +
'function stageLine(p) { var r = p.lastResult; if (!r || !r.stageTimings) return ""; var tm = r.stageTimings; function f(v) { return typeof v === "number" ? v + "ms" : "—"; } var s = "DNS " + f(tm.dnsMs) + " · TCP " + f(tm.tcpMs) + " · TLS " + f(tm.tlsMs) + " · TTFB " + f(tm.ttfbMs); if (r.httpStatus != null) s += " · HTTP " + r.httpStatus; if (p.certExpiring) s += " · " + t("certExpiring"); else if (typeof p.certDays === "number") s += " · " + t("certLeft").replace("{n}", String(p.certDays)); return s; }\n' +
'function translateReason(reason) { if (lang !== "zh" || !reason) return reason || ""; if (reason === "No conclusive result") return "无确定结果"; if (reason === "DNS channels failed; cannot confirm") return "DNS 通道失败；无法确认"; if (reason === "NXDOMAIN: no A/AAAA/CNAME record") return "NXDOMAIN：无 A/AAAA/CNAME 记录"; if (reason === "SERVFAIL: no A/AAAA/CNAME record") return "SERVFAIL：无 A/AAAA/CNAME 记录"; if (reason === "No A/AAAA/CNAME record") return "无 A/AAAA/CNAME 记录"; if (reason === "TLS certificate expired") return "TLS 证书已过期"; if (reason === "TLS certificate does not match this domain") return "TLS 证书与该域名不匹配"; var m = reason.match(/^TCP connect failed: (.+)$/); if (m) return "TCP 连接失败：" + m[1]; m = reason.match(/^TLS handshake failed: (.+)$/); if (m) return "TLS 握手失败：" + m[1]; m = reason.match(/^HTTP request failed: (.+)$/); if (m) return "HTTP 请求失败：" + m[1]; m = reason.match(/^HTTP status (\\d+) not allowed$/); if (m) return "HTTP 状态码 " + m[1] + " 不在允许范围"; m = reason.match(/^Stages passed: DNS (.+), TCP (\\S+), (TLS|plain HTTP), HTTP (\\d+)(.*)$/); if (m) { var tail = m[5].replace(", CERT_EXPIRING", "，证书即将过期").replace(", latency warning", "，延迟警告").replace(", latency critical", "，延迟严重"); return "四层全部通过：DNS " + m[1] + "，TCP " + m[2] + "，" + (m[3] === "TLS" ? "TLS" : "纯 HTTP") + "，HTTP " + m[4] + tail; } m = reason.match(/^Authority node unreachable: (.+)$/); if (m) return "权威节点失联：" + m[1]; m = reason.match(/^Authority node reported no verdict for this domain: (.+)$/); if (m) return "权威节点未上报该域名：" + m[1]; return reason; }\n' +
'function reasonText(p) { var r = p.lastResult; if (!r) return t("noData"); if (p.failureStage) return t("stageFailed").replace("{stage}", p.failureStage) + " — " + translateReason(r.reason || ""); var methods = p.resolutionMethods || []; if ((p.status === "online" || p.status === "degraded") && methods.length) { var targets = r.targets || []; var names = methods.map(function (m) { return m + " " + t("record"); }).join(" / "); var resolved = ""; if (targets.length > 1) resolved = t("resolvedTo") + " " + maskIp(targets[0]) + " " + t("etcAddresses").replace("{n}", String(targets.length)); else if (targets.length === 1) resolved = t("resolvedTo") + " " + maskIp(targets[0]); return t("stagesPassed") + "（" + names + "）：" + resolved; } return translateReason(r.reason || ""); }\n' +
'function render(probes) {\n' +
'  var RANK = { online: 0, degraded: 1, unknown: 2, offline: 3 };\n' +
'  probes = probes.map(function (p, i) { return { p: p, i: i }; }).sort(function (a, b) { var ra = RANK[a.p.status] == null ? 2 : RANK[a.p.status]; var rb = RANK[b.p.status] == null ? 2 : RANK[b.p.status]; return (ra - rb) || (a.i - b.i); }).map(function (x) { return x.p; });\n' +
'  var total = probes.length, online = 0, offline = 0;\n' +
'  probes.forEach(function (p) { if (p.status === "online" || p.status === "degraded") online++; else if (p.status === "offline") offline++; });\n' +
'  document.getElementById("statTotal").textContent = total;\n' +
'  document.getElementById("statOnline").textContent = online;\n' +
'  document.getElementById("statOffline").textContent = offline;\n' +
'  var latest = 0; probes.forEach(function (p) { var v = p.lastCheckAt ? Date.parse(p.lastCheckAt) : 0; if (v > latest) latest = v; });\n' +
'  document.getElementById("statusText").textContent = t("updated") + " " + (latest ? fmtTime(new Date(latest).toISOString()) : "—");\n' +
'  var grid = document.getElementById("grid"); grid.innerHTML = "";\n' +
'  if (!probes.length) { grid.innerHTML = "<p>" + t("notFound") + "</p>"; return; }\n' +
'  probes.forEach(function (p) {\n' +
'    var card = document.createElement("article"); card.className = "glass card";\n' +
'    var methods = p.resolutionMethods || [];\n' +
'    var hist = (p.history || []).map(function (s) { return \'<span class="\' + esc(s) + \'"></span>\'; }).join("");\n' +
'    var ip = p.resolvedIp ? \'<div class="ip-line">\' + esc(t("resolvedIp")) + ": " + esc(maskIp(p.resolvedIp)) + "</div>" : "";\n' +
'    var sl = stageLine(p); var stageDiv = sl ? \'<div class="stage-line">\' + esc(sl) + "</div>" : "";\n' +
'    var meth = methods.length ? \'<div><span class="method">\' + methods.map(function (m) { return esc(m) + " " + esc(t("record")); }).join(\'</span><span class="method">\') + "</span></div>" : "";\n' +
'    card.innerHTML = \'<div class="card-head"><span class="dot \' + dot(p.status) + \'"></span><h2>\' + esc(p.domain) + "</h2>" + \'<span class="badge \' + esc(p.status) + \'">\' + esc(label(p.status)) + "</span>" + (typeof p.maintenanceUntil === "number" && p.maintenanceUntil > Date.now() ? \'<span class="badge maint">\' + esc(t("maint")) + "</span>" : "") + "</div>" + \'<div class="reason">\' + esc(reasonText(p)) + "</div>" + stageDiv + ip + meth + \'<div class="history">\' + hist + "</div>" + \'<div class="meta-line">\' + esc(t("availability")) + " " + (p.availability == null ? "—" : p.availability + "%") + " &middot; " + esc(t("latency")) + " " + (p.recentLatencyMs == null ? "—" : p.recentLatencyMs + " ms") + " &middot; " + esc(t("checks")) + " " + p.checkCount + " &middot; " + esc(t("lastCheck")) + " " + fmtTime(p.lastCheckAt) + "</div>";\n' +
'    grid.appendChild(card);\n' +
'  });\n' +
'}\n' +
'function applyLang() { document.documentElement.lang = lang === "zh" ? "zh-CN" : "en"; document.title = t("title"); document.getElementById("pageTitle").textContent = t("title"); document.getElementById("langBtn").textContent = lang === "zh" ? "English" : "中文"; document.getElementById("totalLabel").textContent = t("total"); document.getElementById("onlineLabel").textContent = t("online"); document.getElementById("offlineLabel").textContent = t("offline"); document.getElementById("footerText").textContent = t("footer"); }\n' +
'async function refresh() { try { var d = await (await fetch("/api/probes")).json(); var list = d.probes || []; if (domainFilter) list = list.filter(function (p) { return p.domain === domainFilter.toLowerCase(); }); render(list); } catch (e) {} }\n' +
'async function loadBg() { try { var bg = await (await fetch("/api/background")).json(); var img = document.getElementById("backdropImg"); if (bg.imageUrl) img.src = bg.imageUrl; document.getElementById("backdrop").style.filter = "brightness(" + (bg.brightness || 100) + "%)"; } catch (e) {} }\n' +
'document.getElementById("langBtn").addEventListener("click", function () { var u = new URL(location.href); u.searchParams.set("lang", lang === "zh" ? "en" : "zh"); location.href = u.toString(); });\n' +
'applyLang(); loadBg(); refresh(); setInterval(refresh, 30000);\n' +
'</scr' + 'ipt>\n</body>\n</html>\n';

// ---------- Request handling ----------

// Security headers on every response this Worker serves: API JSON,
// the status page, and the badge. The main page (INDEX_HTML) gets
// the same table from cf_deploy.py's generated block. No CSP: the
// pages use inline scripts/styles, so a strict policy would need
// nonces or a rewrite; the headers below are safe as-is.
const SECURITY_HEADERS = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "SAMEORIGIN",
  "Referrer-Policy": "no-referrer",
};
function jsonResponse(obj, statusCode, extraHeaders) {
  return new Response(JSON.stringify(obj), {
    status: statusCode || 200,
    headers: Object.assign({ "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }, SECURITY_HEADERS, extraHeaders || {}),
  });
}

async function readJsonBody(request) {
  const text = await request.text();
  if (!text) return {};
  if (text.length > 16 * 1024 * 1024) throw new Error("Body too large");
  return JSON.parse(text);
}

function normalizeDomain(raw) {
  if (typeof raw !== "string") return null;
  let d = raw.trim().toLowerCase();
  d = d.replace(/^https?:\/\//, "").replace(/^www\./, "");
  d = d.split("/")[0].split("?")[0].split("#")[0].split(":")[0];
  if (!d || d.length > 253 || !/^[a-z0-9._-]+$/.test(d) || !d.includes(".")) return null;
  return d;
}

// Config backup: one JSON file holding the probe list, alert
// settings, poll interval, background and recent events, so a
// database move or an accidental delete can be undone by importing
// it again. The management password itself is never included, and
// neither are the self-hosted default-background chunks (those are
// deployment assets, re-seeded separately). Probes are backed up as
// configuration only (domain + paused); live counters restart fresh
// after a restore instead of resurrecting stale numbers.
function buildConfigBackup(state) {
  return {
    version: 1,
    app: "domain-probe-monitoring",
    exportedAt: new Date().toISOString(),
    probes: state.probes.map((p) => ({ domain: p.domain, paused: p.paused === true, ...(p.latencyBands ? { latencyBands: p.latencyBands } : {}) })),
    alertSettings: state.alertSettings,
    settings: { pollIntervalMs: state.pollIntervalMs },
    background: state.background,
    events: state.events,
    countDate: state.countDate,
    authorityConfig: state.authorityConfig || null,
  };
}

function validateConfigBackup(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) return { error: "Invalid backup file" };
  if (body.version !== 1) return { error: "Unsupported backup version" };
  if (!Array.isArray(body.probes)) return { error: "Backup has no probe list" };
  const seen = new Set();
  const probes = [];
  let dropped = 0;
  for (const raw of body.probes) {
    const d = normalizeDomain(raw && raw.domain);
    if (!d || seen.has(d)) { dropped++; continue; }
    seen.add(d);
    const p = newProbe(d);
    p.paused = raw.paused === true;
    if (raw.latencyBands !== undefined) {
      const bands = parseLatencyBands(raw.latencyBands);
      if (bands === undefined) return { error: "Backup latency bands are invalid" };
      if (bands && Object.keys(bands).length) p.latencyBands = bands;
    }
    probes.push(p);
  }
  if (!probes.length) return { error: "Backup has no valid probes" };
  const data = { probes: probes.slice(0, MAX_PROBES), dropped };
  if (body.alertSettings !== undefined) {
    const s = normalizeAlertSettings(body.alertSettings);
    if (body.alertSettings && typeof body.alertSettings === "object" && body.alertSettings.type && body.alertSettings.type !== "off" && s.type === "off") {
      return { error: "Backup alert settings are incomplete (missing token/chat or URL)" };
    }
    data.alertSettings = s;
  }
  if (body.settings !== undefined && body.settings && typeof body.settings === "object") {
    data.settings = { pollIntervalMs: clampIntervalMs(body.settings.pollIntervalMs) };
  }
  if (body.background !== undefined) {
    const bg = normalizeBackground(body.background);
    if (bg.imageUrl && bg.imageUrl.startsWith("data:")) {
      const b64 = bg.imageUrl.split(",")[1] || "";
      if (Math.floor((b64.length * 3) / 4) > MAX_IMAGE_BYTES) return { error: "Backup background image is larger than 10MB" };
    }
    data.background = bg;
  }
  if (Array.isArray(body.events)) {
    data.events = body.events.filter((e) => e && typeof e === "object").slice(0, 50);
  }
  if (typeof body.countDate === "string" && /^\d{4}-\d{2}-\d{2}$/.test(body.countDate)) data.countDate = body.countDate;
  if (body.authorityConfig !== undefined) {
    if (body.authorityConfig === null) {
      data.authorityConfig = null;
    } else {
      const cfg = parseAuthorityConfig(body.authorityConfig);
      if (!cfg) return { error: "Backup authority config is invalid" };
      data.authorityConfig = cfg;
    }
  }
  return { data };
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      const pathname = url.pathname;

      // Static assets (Workers Static Assets, ASSETS binding). The
      // frontend is served from ./public and only calls relative /api/*.
      // Public read-only routes come first: the status page needs no
      // state and no password; the badge reads probe state only.
      if (pathname === "/status" && request.method === "GET") {
        return new Response(STATUS_HTML, {
          headers: Object.assign({ "Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=300" }, SECURITY_HEADERS),
        });
      }
      if (pathname === "/badge.svg" && request.method === "GET") {
        if (!env.PROBE_DB) {
          return jsonResponse({ error: "PROBE_DB binding is not configured" }, 500);
        }
        const badgeState = await loadState(env, { skipBackgroundChunks: true });
        await ensureDailyReset(env, badgeState);
        return badgeResponse(badgeState, url.searchParams);
      }
      // Deploy note: cf_deploy.py string-matches the block below
      // verbatim; keep its shape (the deployed page response is
      // generated from it, with SECURITY_HEADERS merged in).
      if (!pathname.startsWith("/api/")) {
        if (env.ASSETS && typeof env.ASSETS.fetch === "function") {
          return await env.ASSETS.fetch(request);
        }
        return jsonResponse({ error: "Not found" }, 404);
      }

      // GET rate limit, checked before any D1 read so a rejected
      // request costs nothing. See checkRateLimit for the design.
      if (request.method === "GET") {
        const retryAfter = checkRateLimit(request);
        if (retryAfter !== null) return jsonResponse({ error: "Too many requests, try again later" }, 429, { "Retry-After": String(retryAfter) });
      }

      if (!env.PROBE_DB) {
        return jsonResponse({ error: "PROBE_DB binding is not configured" }, 500);
      }

      // Only the background endpoints need the default-background
      // chunks; every other /api path skips them (see loadState).
      const needsBackground = pathname === "/api/background" || pathname === "/api/background/reset";
      const state = await loadState(env, { skipBackgroundChunks: !needsBackground });
      // Daily reset: check counts go back to zero at midnight
      // (Asia/Shanghai). Checked lazily on every request, so the reset
      // lands within one poll interval after midnight.
      await ensureDailyReset(env, state);
      // Persist the seeded defaults on first use so later requests
      // see the same list even if D1 was previously empty.
      if (state.seeded) await saveProbes(env, state.probes);

      // Auth: viewing (GET) is open so anyone with the link can watch;
      // every change (POST) needs the management password.
      if (pathname === "/api/auth/status" && request.method === "GET") {
        const authed = state.passwordSet
          ? (await verifyPassword(env, state, request, requestPassword(request))).result === "ok"
          : false;
        return jsonResponse({ passwordSet: state.passwordSet, authed });
      }
      if (pathname === "/api/auth/login" && request.method === "POST") {
        const body = await readJsonBody(request);
        if (!state.passwordSet) return jsonResponse({ ok: true, passwordSet: false });
        const v = await verifyPassword(env, state, request, body.password);
        if (v.result === "ok") return jsonResponse({ ok: true });
        if (v.result === "locked") return lockedResponse(v.retryAfter);
        return jsonResponse({ error: "Wrong password" }, 401);
      }
      if (pathname === "/api/auth/password" && request.method === "POST") {
        const body = await readJsonBody(request);
        if (typeof body.newPassword !== "string" || body.newPassword.length < 4) {
          return jsonResponse({ error: "Password must be at least 4 characters" }, 400);
        }
        if (state.passwordSet) {
          const v = await verifyPassword(env, state, request, body.currentPassword);
          if (v.result === "locked") return lockedResponse(v.retryAfter);
          if (v.result !== "ok") return jsonResponse({ error: "Current password is wrong" }, 401);
        }
        await savePassword(env, body.newPassword);
        return jsonResponse({ ok: true });
      }
      const isMutation = request.method === "POST" && pathname.startsWith("/api/") && !pathname.startsWith("/api/auth/") && pathname !== "/api/nodes/report";
      if (isMutation && state.passwordSet) {
        const v = await verifyPassword(env, state, request, requestPassword(request));
        if (v.result === "locked") return lockedResponse(v.retryAfter);
        if (v.result !== "ok") return jsonResponse({ error: "Unauthorized: management password required" }, 401);
      }

      // Config backup: export needs the management password because
      // the file contains alert secrets (bot token / webhook URL);
      // import is a POST, so the mutation guard above already
      // checked the password (with rate limiting).
      if (pathname === "/api/config/export" && request.method === "GET") {
        if (state.passwordSet) {
          const v = await verifyPassword(env, state, request, requestPassword(request));
          if (v.result === "locked") return lockedResponse(v.retryAfter);
          if (v.result !== "ok") return jsonResponse({ error: "Unauthorized: management password required" }, 401);
        }
        return jsonResponse(buildConfigBackup(state));
      }
      if (pathname === "/api/config/import" && request.method === "POST") {
        let body;
        try {
          body = await readJsonBody(request);
        } catch {
          return jsonResponse({ error: "Invalid JSON" }, 400);
        }
        const checked = validateConfigBackup(body);
        if (checked.error) return jsonResponse({ error: checked.error }, 400);
        const d = checked.data;
        await saveProbes(env, d.probes);
        if (d.alertSettings) await saveAlertSettings(env, d.alertSettings);
        if (d.settings) await saveSettings(env, d.settings);
        if (d.background) await dbPut(env, "background", JSON.stringify(d.background));
        if (d.events) await saveEvents(env, d.events);
        if (d.countDate) await dbPut(env, "count-date", d.countDate);
        if (d.authorityConfig !== undefined) await saveAuthorityConfig(env, d.authorityConfig);
        return jsonResponse({ ok: true, restored: { probes: d.probes.length, dropped: d.dropped, alerts: d.alertSettings ? d.alertSettings.type : "unchanged", authority: d.authorityConfig === undefined ? "unchanged" : (d.authorityConfig ? "set" : "cleared") } });
      }

      if (pathname === "/api/stats" && request.method === "GET") {
        const domain = normalizeDomain(url.searchParams.get("domain"));
        if (!domain) return jsonResponse({ error: "domain is required" }, 400);
        const days = Math.min(31, Math.max(1, parseInt(url.searchParams.get("days") || "30", 10) || 30));
        const rows = await readDailyStats(env, domain, days);
        let checks = 0, up = 0, sumMs = 0, samples = 0;
        const stageSums = {};
        for (const key of STAGE_KEYS) stageSums[key] = { sum: 0, n: 0 };
        const series = rows.map((r) => {
          checks += r.checks;
          up += r.up;
          sumMs += r.sumMs;
          samples += r.samples;
          for (const key of STAGE_KEYS) { stageSums[key].sum += r.stages[key].sum; stageSums[key].n += r.stages[key].n; }
          return {
            date: r.date,
            checks: r.checks,
            up: r.up,
            availability: r.checks ? Math.round((r.up / r.checks) * 1000) / 10 : null,
            avgLatencyMs: r.samples ? Math.round(r.sumMs / r.samples) : null,
            stageAvgMs: stageAverages(r.stages),
          };
        });
        return jsonResponse({
          domain,
          days,
          checks,
          up,
          availability: checks ? Math.round((up / checks) * 1000) / 10 : null,
          avgLatencyMs: samples ? Math.round(sumMs / samples) : null,
          stageAvgMs: stageAverages(stageSums),
          series,
        });
      }

      if (pathname === "/api/nodes" && request.method === "GET") {
        const now = Date.now();
        const nodes = await readNodeReports(env);
        return jsonResponse({ nodes: nodes.map((n) => ({ ...n, ageMs: now - (typeof n.receivedAt === "number" ? n.receivedAt : 0), stale: now - (typeof n.receivedAt === "number" ? n.receivedAt : 0) > NODE_STALE_MS, staleAlerted: !!(state.nodeStaleAlerts && state.nodeStaleAlerts[n.nodeId] !== undefined) })) });
      }

      // Authority routing (plan §3/§5.2): which node judges which
      // domain. Reading is open; writing is a POST, so the mutation
      // guard above already checked the management password. A null
      // body clears the key (rollback to Worker judging).
      if (pathname === "/api/authority" && request.method === "GET") {
        return jsonResponse({ authorityConfig: state.authorityConfig || null });
      }
      if (pathname === "/api/authority" && request.method === "POST") {
        let body;
        try {
          body = await readJsonBody(request);
        } catch {
          return jsonResponse({ error: "Invalid JSON" }, 400);
        }
        if (body === null) {
          await saveAuthorityConfig(env, null);
          return jsonResponse({ authorityConfig: null });
        }
        const cfg = parseAuthorityConfig(body);
        if (!cfg) return jsonResponse({ error: "Invalid authority config" }, 400);
        await saveAuthorityConfig(env, cfg);
        return jsonResponse({ authorityConfig: cfg });
      }

      // Issuing and removing node tokens are management changes, so
      // the mutation guard above already checked the password.
      if (pathname === "/api/nodes/token" && request.method === "POST") {
        let body;
        try {
          body = await readJsonBody(request);
        } catch {
          body = {};
        }
        const nodeId = typeof body.nodeId === "string" && body.nodeId.trim() ? body.nodeId.trim().slice(0, 64) : null;
        const list = await loadNodeTokens(env);
        const token = [...crypto.getRandomValues(new Uint8Array(32))].map((b) => b.toString(16).padStart(2, "0")).join("");
        const salt = [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");
        const entry = { id: "token-" + salt.slice(0, 8), nodeId: nodeId || ("node-" + (list.length + 1)), salt, hash: await sha256Hex(salt + ":" + token), createdAt: new Date().toISOString() };
        list.push(entry);
        await saveNodeTokens(env, list);
        return jsonResponse({ ok: true, id: entry.id, nodeId: entry.nodeId, token });
      }

      if (pathname === "/api/nodes/remove" && request.method === "POST") {
        let body;
        try {
          body = await readJsonBody(request);
        } catch {
          return jsonResponse({ error: "Invalid JSON" }, 400);
        }
        const id = typeof body.id === "string" ? body.id : (typeof body.nodeId === "string" ? body.nodeId : "");
        if (!id) return jsonResponse({ error: "id is required" }, 400);
        const list = (await loadNodeTokens(env)).filter((t) => t.id !== id && t.nodeId !== id);
        await saveNodeTokens(env, list);
        await dbDelete(env, "node-report:" + id);
        return jsonResponse({ ok: true });
      }

      // Reporter uploads: authenticated by node token, not by the
      // management password (the mutation guard exempts this path).
      if (pathname === "/api/nodes/report" && request.method === "POST") {
        const tokenEntry = await checkNodeToken(env, request.headers.get("x-node-token") || "");
        if (!tokenEntry) return jsonResponse({ error: "Unauthorized: valid node token required" }, 401);
        let body;
        try {
          body = await readJsonBody(request);
        } catch {
          return jsonResponse({ error: "Invalid JSON" }, 400);
        }
        const nodeId = typeof body.nodeId === "string" ? body.nodeId.trim() : "";
        if (!nodeId) return jsonResponse({ error: "nodeId is required" }, 400);
        if (nodeId !== tokenEntry.nodeId) return jsonResponse({ error: "nodeId does not match this token" }, 403);
        if (!Array.isArray(body.results) || body.results.length === 0 || body.results.length > MAX_PROBES) {
          return jsonResponse({ error: "results must be a non-empty array of at most " + MAX_PROBES }, 400);
        }
        const results = [];
        for (const r of body.results) {
          const domain = normalizeDomain(r && r.domain);
          if (!domain) return jsonResponse({ error: "invalid domain in results" }, 400);
          const status = r.status;
          if (status !== "online" && status !== "degraded" && status !== "offline" && status !== "unknown") {
            return jsonResponse({ error: "invalid status in results" }, 400);
          }
          results.push({
            domain,
            status,
            failureStage: typeof r.failureStage === "string" ? r.failureStage : null,
            reason: typeof r.reason === "string" ? r.reason.slice(0, 200) : null,
            latencyMs: typeof r.latencyMs === "number" && Number.isFinite(r.latencyMs) ? r.latencyMs : null,
            stageTimings: r.stageTimings && typeof r.stageTimings === "object" ? r.stageTimings : null,
            checkedAt: typeof r.checkedAt === "string" ? r.checkedAt : null,
          });
        }
        // The reporting IP is captured server-side (CF-Connecting-IP,
        // else the first X-Forwarded-For hop) so the nodes card can
        // show where each node reports from. It is the request's
        // source address, not anything the reporter claims.
        const ipFromHeaders = request.headers.get("CF-Connecting-IP") || (request.headers.get("X-Forwarded-For") || "").split(",")[0].trim();
        const reporterIp = /^[0-9a-fA-F:.]{1,45}$/.test(ipFromHeaders) ? ipFromHeaders : null;
        const report = { nodeId, ip: reporterIp, reportedAt: typeof body.reportedAt === "string" ? body.reportedAt : new Date().toISOString(), receivedAt: Date.now(), results };
        await dbPut(env, "node-report:" + nodeId, JSON.stringify(report));
        return jsonResponse({ ok: true });
      }

      if (pathname === "/api/badge.svg" && request.method === "GET") {
        return badgeResponse(state, url.searchParams);
      }

      if (pathname === "/api/alerts" && request.method === "GET") {
        return jsonResponse(maskedAlertSettings(state.alertSettings));
      }

      if (pathname === "/api/alerts" && request.method === "POST") {
        const body = await readJsonBody(request);
        let settings;
        if (body.type === "webhook") {
          if (typeof body.url !== "string" || !/^https?:\/\//.test(body.url.trim())) {
            return jsonResponse({ error: "Webhook URL must start with http:// or https://" }, 400);
          }
          settings = { type: "webhook", url: body.url.trim() };
        } else if (body.type === "telegram") {
          // An empty token keeps the stored one, so editing the chat ID
          // does not force re-typing the token.
          const existing = normalizeAlertSettings(state.alertSettings);
          const token = (typeof body.botToken === "string" ? body.botToken.trim() : "") || (existing.type === "telegram" ? existing.botToken : "");
          const chatId = typeof body.chatId === "string" ? body.chatId.trim() : "";
          if (!token || !chatId) {
            return jsonResponse({ error: "Telegram needs a bot token and a chat ID" }, 400);
          }
          const info = await resolveTelegramInfo(token, chatId);
          settings = { type: "telegram", botToken: token, chatId, ...info };
        } else {
          settings = { type: "off" };
        }
        await saveAlertSettings(env, settings);
        return jsonResponse(maskedAlertSettings(settings));
      }

      if (pathname === "/api/alerts/test" && request.method === "POST") {
        const settings = normalizeAlertSettings(state.alertSettings);
        if (settings.type === "off") return jsonResponse({ error: "Alerts are not configured" }, 400);
        const text = "[域名探针提醒] 测试提醒：提醒通道正常。";
        await sendAlertText(settings, text);
        return jsonResponse({ ok: true });
      }

      if (pathname === "/api/probes" && request.method === "GET") {
        const groupCount = splitProbeGroups(state.probes.filter((p) => !p.paused).map((p) => p.domain)).length;
        return jsonResponse({ probes: publicProbes(state), events: state.events, serverNow: new Date().toISOString(), pollIntervalMs: state.pollIntervalMs, lastFullRoundAt: state.lastFullRoundAt || null, nextRoundAt: state.lastFullRoundAt ? new Date(Date.parse(state.lastFullRoundAt) + state.pollIntervalMs).toISOString() : null, groupCount, roundGroup: groupCount > 1 ? ((state.roundGroup || 0) % groupCount) : 0 });
      }

      if (pathname === "/api/probes" && request.method === "POST") {
        const body = await readJsonBody(request);
        const rawList = [];
        if (typeof body.domain === "string") rawList.push(body.domain);
        if (typeof body.domains === "string") rawList.push(...body.domains.split(/[\s,;]+/));
        if (Array.isArray(body.domains)) rawList.push(...body.domains);
        const added = [];
        const invalid = [];
        for (const raw of rawList) {
          const d = normalizeDomain(raw);
          if (!d) { if (String(raw || "").trim()) invalid.push(String(raw)); continue; }
          if (state.probes.some((p) => p.domain === d)) continue;
          if (state.probes.length >= MAX_PROBES) { invalid.push(d + " (limit 20)"); continue; }
          const p = newProbe(d);
          state.probes.push(p);
          added.push(d);
        }
        await saveProbes(env, state.probes);
        return jsonResponse({ added, invalid, probes: publicProbes(state) });
      }

      if (pathname === "/api/probes/remove" && request.method === "POST") {
        const body = await readJsonBody(request);
        const d = normalizeDomain(body.domain);
        state.probes = state.probes.filter((p) => p.domain !== d);
        await saveProbes(env, state.probes);
        return jsonResponse({ probes: publicProbes(state) });
      }

      if (pathname === "/api/probes/pause" && request.method === "POST") {
        const body = await readJsonBody(request);
        const d = normalizeDomain(body.domain);
        const p = state.probes.find((x) => x.domain === d);
        if (p) p.paused = body.paused !== false;
        await saveProbes(env, state.probes);
        return jsonResponse({ probes: publicProbes(state) });
      }

      if (pathname === "/api/probes/pause-all" && request.method === "POST") {
        const body = await readJsonBody(request);
        for (const p of state.probes) p.paused = body.paused !== false;
        await saveProbes(env, state.probes);
        return jsonResponse({ probes: publicProbes(state) });
      }

      if (pathname === "/api/probes/order" && request.method === "POST") {
        const body = await readJsonBody(request);
        if (Array.isArray(body.order)) {
          const wanted = body.order.map(normalizeDomain).filter(Boolean);
          const byDomain = new Map(state.probes.map((p) => [p.domain, p]));
          const reordered = [];
          for (const d of wanted) {
            const p = byDomain.get(d);
            if (p && !reordered.includes(p)) reordered.push(p);
          }
          for (const p of state.probes) if (!reordered.includes(p)) reordered.push(p);
          state.probes = reordered;
          await saveProbes(env, state.probes);
        }
        return jsonResponse({ probes: publicProbes(state) });
      }

      if (pathname === "/api/probes/bands" && request.method === "POST") {
        const body = await readJsonBody(request);
        const d = normalizeDomain(body.domain);
        const p = state.probes.find((x) => x.domain === d);
        if (!p) return jsonResponse({ error: "Unknown domain" }, 404);
        // latencyBands: null clears the overrides (global bounds
        // apply again); an object sets per-stage overrides; anything
        // else is a 400. A bare save with no latencyBands key leaves
        // the probe untouched, so stray requests cannot wipe it.
        if (body.latencyBands !== undefined) {
          const parsed = parseLatencyBands(body.latencyBands);
          if (parsed === undefined) return jsonResponse({ error: "Invalid latency bands: each stage needs [warning, critical] with 0 < warning < critical" }, 400);
          p.latencyBands = parsed && Object.keys(parsed).length ? parsed : null;
          await saveProbes(env, state.probes);
        }
        return jsonResponse({ probes: publicProbes(state) });
      }

      if (pathname === "/api/probes/maintenance" && request.method === "POST") {
        const body = await readJsonBody(request);
        const d = normalizeDomain(body.domain);
        const p = state.probes.find((x) => x.domain === d);
        if (!p) return jsonResponse({ error: "Unknown domain" }, 404);
        // minutes: 1..1440 sets a window starting now; 0 or null
        // clears it. Anything else is a 400. A body without the
        // minutes key leaves the probe untouched, so stray requests
        // cannot wipe a running window.
        if (body.minutes !== undefined) {
          if (body.minutes === null || body.minutes === 0) {
            p.maintenanceUntil = null;
          } else if (typeof body.minutes !== "number" || !Number.isFinite(body.minutes) || body.minutes < 1 || body.minutes > 1440) {
            return jsonResponse({ error: "Invalid maintenance window: minutes must be 1..1440, or 0/null to clear" }, 400);
          } else {
            p.maintenanceUntil = Date.now() + Math.round(body.minutes * 60000);
          }
          await saveProbes(env, state.probes);
        }
        return jsonResponse({ probes: publicProbes(state) });
      }

      if (pathname === "/api/probes/check" && request.method === "POST") {
        const body = await readJsonBody(request);
        // The stored interval changes ONLY on a bare { intervalMs }
        // save: the explicit save the page sends when the user
        // changes the select. Tick and button requests (which carry
        // force/domain) never rewrite it, so a stale tab running
        // older page code cannot fight the stored interval on every
        // tick and desync the countdown from the stored schedule.
        const isIntervalSave = body.intervalMs !== undefined && body.force === undefined && body.domain === undefined;
        if (isIntervalSave) {
          const iv = clampIntervalMs(body.intervalMs);
          if (iv !== state.pollIntervalMs) {
            state.pollIntervalMs = iv;
            await saveSettings(env, { pollIntervalMs: iv });
          }
        }
        const domains = body.domain ? [normalizeDomain(body.domain)].filter(Boolean) : null;
        // A single-probe check is an explicit button click: always run.
        // A full check runs only when due, unless the caller forces it
        // (the 立即巡检 button / first check after adding a probe).
        const force = body.force === true || !!body.domain;
        const { results, events, skipped, probes, groupIndex, groupCount } = await runDueRound(env, state, domains, force);
        // Events were already merged and saved by runDueRound; the
        // response carries the freshly applied probe list, not the
        // snapshot loaded before the round.
        return jsonResponse({ results, events, skipped, probes: probes.map(publicProbe), groupIndex, groupCount });
      }

      if (pathname === "/api/background" && request.method === "GET") {
        return jsonResponse(backgroundResponse(state));
      }

      if (pathname === "/api/background" && request.method === "POST") {
        const body = await readJsonBody(request);
        if (body.brightness !== undefined) state.background.brightness = clampBrightness(body.brightness);
        if (typeof body.url === "string" && body.url.trim()) {
          await setBackgroundFromUrl(state, body.url.trim());
        } else if (typeof body.dataUrl === "string" && body.dataUrl.trim()) {
          const m = body.dataUrl.match(/^data:(image\/(jpeg|png));base64,(.+)$/);
          if (!m) return jsonResponse({ error: "Upload must be a JPG/PNG data URL" }, 400);
          const bytes = base64ToBytes(m[3]);
          if (bytes.length > MAX_IMAGE_BYTES) return jsonResponse({ error: "Image is larger than 10MB" }, 400);
          const mime = imageMimeFromBytes(bytes);
          if (mime !== "image/jpeg" && mime !== "image/png") return jsonResponse({ error: "Upload must be a real JPG/PNG image" }, 400);
          state.background = { imageUrl: "data:" + mime + ";base64," + bytesToBase64(bytes), sourceUrl: null, brightness: state.background.brightness, isCustom: true };
        }
        await saveBackground(env, state.background);
        return jsonResponse(backgroundResponse(state));
      }

      if (pathname === "/api/background/reset" && request.method === "POST") {
        state.background = { imageUrl: null, sourceUrl: null, brightness: 100, isCustom: false };
        await saveBackground(env, state.background);
        return jsonResponse(backgroundResponse(state));
      }

      // Maintenance write path for D1, gated by the same management
      // password as every other POST. The Worker writes D1 through its
      // binding in milliseconds, while writing D1 from outside through
      // the Cloudflare API channel takes minutes per call — so bulk
      // maintenance (e.g. seeding the self-hosted default background
      // in chunks) goes through here over plain HTTPS instead.
      // Body: { key, value } — value is a string to store, or null to
      // delete the row. No read: state stays readable only through the
      // existing masked endpoints.
      if (pathname === "/api/admin/kv" && request.method === "POST") {
        const body = await readJsonBody(request);
        if (!isAdminKvKey(body.key)) {
          return jsonResponse({ error: "Invalid or protected key" }, 400);
        }
        if (body.value === null) {
          await dbDelete(env, body.key);
          return jsonResponse({ ok: true, key: body.key, deleted: true });
        }
        if (typeof body.value !== "string" || body.value.length > 1000000) {
          return jsonResponse({ error: "Value must be a string of at most 1000000 characters" }, 400);
        }
        await dbPut(env, body.key, body.value);
        return jsonResponse({ ok: true, key: body.key });
      }

      return jsonResponse({ error: "Not found" }, 404);
    } catch (err) {
      return jsonResponse({ error: err && err.message ? err.message : String(err) }, 500);
    }
  },

  // Cron Trigger: background probing even when nobody has the page
  // open. Runs every minute (see [triggers] in wrangler.toml and the
  // schedules set by the deploy script). Status changes are stored
  // in D1; alerts are debounced (3 consecutive failures, 10-minute
  // cooldown per level, recovery after 2 healthy rounds) and sent
  // from here only, so a transition alone never spams.
  async scheduled(event, env, ctx) {
    try {
      if (!env.PROBE_DB) return;
      const state = await loadState(env, { skipBackgroundChunks: true });
      await ensureDailyReset(env, state);
      const { results, probes } = await runDueRound(env, state, null, false);
      // collectAlerts reads the freshly applied probes. Its flag
      // mutations (cooldowns/alerted) are merged onto the current
      // probes row with compare-and-swap instead of writing the
      // pre-round snapshot back over newer data.
      const { jobs, changed } = collectAlerts({ ...state, probes }, results.map((r) => r.domain));
      if (jobs.length) await sendAlertJobs(state.alertSettings, jobs);
      if (changed) {
        for (let attempt = 0; attempt < 3; attempt++) {
          const fresh = await loadState(env, { skipBackgroundChunks: true });
          for (const p of probes) {
            const fp = fresh.probes.find((x) => x.domain === p.domain);
            if (!fp) continue;
            fp.alertCooldowns = p.alertCooldowns;
            fp.alerted = p.alerted;
            fp.alertedLevel = p.alertedLevel;
          }
          if (await casSaveProbes(env, fresh.probesRaw, fresh.probes)) break;
        }
      }
      // Node-stale alerts: one "lost" alert per silence episode, one
      // "recovered" when the node reports again, through the same
      // channel as the probe alerts. Runs on the same cron pass, so
      // a silent authority node is noticed within about a minute of
      // crossing the staleness threshold.
      let nodeReports = [];
      try { if (env.PROBE_DB) nodeReports = await readNodeReports(env); } catch { nodeReports = []; }
      const staleCheck = collectNodeStaleAlerts(state, nodeReports, Date.now());
      if (staleCheck.jobs.length) await sendAlertJobs(state.alertSettings, staleCheck.jobs);
      if (staleCheck.changed) await dbPut(env, "node-stale-alerts", JSON.stringify(staleCheck.alerted));
      await pruneDailyStats(env);
    } catch (e) {
      console.error("scheduled probe failed", e);
    }
  },
};
