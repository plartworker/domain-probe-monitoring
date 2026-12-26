"use strict";
// Domain Probe Monitoring — standalone reimplementation.
// Zero npm dependencies. Node 18+ (global fetch, built-in http/fs).
// Probe list and background settings persist to data/*.json (gitignored).
// This is NOT an export of the hosted Muse artifact; it was rebuilt from
// the described behaviour. See README.md.

const http = require("http");
const net = require("net");
const tls = require("tls");
const fs = require("fs");
const path = require("path");

const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, "data");
const PROBES_FILE = path.join(DATA_DIR, "probes.json");
const BACKGROUND_FILE = path.join(DATA_DIR, "background.json");
const DAILY_COUNT_FILE = path.join(DATA_DIR, "daily-count.json");
const DAILY_STATS_FILE = path.join(DATA_DIR, "daily-stats.json");

const PRESETS = ["doc.hidns.vip", "google.com", "github.com", "cloudflare.com", "baidu.com"];
// Layered judgement (see dominpro.md design): DNS -> TCP -> TLS -> HTTP,
// short-circuiting at the first failed stage. The DNS stage considers only
// A/AAAA/CNAME: a domain with nothing but NS records fails DNS here. Only
// A and AAAA are queried — a CNAME chain rides along in those answers, so
// the CNAME method is derived from answer record types (mirrors the
// Worker, where each query spends the round's subrequest budget).
const DNS_TYPES = ["A", "AAAA"];
const DNS_RECORD_METHODS = { 1: "A", 28: "AAAA", 5: "CNAME" };
const MAX_PROBES = 20;
const DEFAULT_BACKGROUND_URL = "https://heixmi.com/wp-content/uploads/2025/06/19.jpg";
const MAX_IMAGE_BYTES = 10 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 8000;
const TCP_TIMEOUT_MS = 3000;
const TLS_TIMEOUT_MS = 5000;
const HTTP_ALLOWED_STATUSES = [200, 301, 302];
// Latency bands per stage (warning / critical upper bounds, ms).
// Kept identical to the Worker version: the bounds sit above the
// normal baseline of the measurement path, so ordinary jitter only
// degrades the displayed status instead of flapping it.
const LATENCY_BANDS = {
  dnsMs: [200, 800],
  tcpMs: [300, 900],
  tlsMs: [400, 1200],
  ttfbMs: [1500, 4000],
};

function stageLatencyLevel(timings, bands) {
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

// Per-domain latency bands, kept identical to the Worker version:
// a probe may override any subset of the four stages; the rest keep
// the global bounds. null = no overrides. Returns undefined for
// malformed input (see the Worker for the exact rules).
function parseLatencyBands(raw) {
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

function resolveLatencyBands(probe) {
  const overrides = probe && parseLatencyBands(probe.latencyBands);
  if (!overrides || Object.keys(overrides).length === 0) return LATENCY_BANDS;
  return { ...LATENCY_BANDS, ...overrides };
}

function ensureDataDir() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

function loadJson(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return fallback;
  }
}

function saveJson(file, value) {
  ensureDataDir();
  const tmp = file + ".tmp-" + process.pid;
  fs.writeFileSync(tmp, JSON.stringify(value, null, 2), "utf8");
  fs.renameSync(tmp, file);
}

function seedProbes() {
  return PRESETS.map((domain) => newProbe(domain));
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
    latencyLevel: "none",
    failureStage: null,
    stageTimings: null,
    certDays: null,
    certExpiring: false,
    // Per-domain latency-band overrides; null = global LATENCY_BANDS.
    latencyBands: null,
    // Maintenance window end (epoch ms); null = none. The node sends
    // no alerts, so this is display state synced from the central
    // probe list; the Worker enforces the silence.
    maintenanceUntil: null,
    history: [], // last 40 statuses, oldest first
    lastResult: null,
  };
}

let probes = loadJson(PROBES_FILE, null);
if (!Array.isArray(probes) || probes.length === 0) {
  probes = seedProbes();
  saveJson(PROBES_FILE, probes);
}
// Normalise older / hand-edited files.
probes = probes.map((p) => {
  const probe = { ...newProbe(p.domain), ...p, history: Array.isArray(p.history) ? p.history.slice(-40) : [] };
  const bands = parseLatencyBands(probe.latencyBands);
  probe.latencyBands = bands && Object.keys(bands).length ? bands : null;
  probe.maintenanceUntil = typeof probe.maintenanceUntil === "number" && Number.isFinite(probe.maintenanceUntil) ? probe.maintenanceUntil : null;
  return probe;
});
if (probes.length > MAX_PROBES) probes = probes.slice(0, MAX_PROBES);

let background = loadJson(BACKGROUND_FILE, null);
if (!background || typeof background !== "object") {
  background = { imageUrl: null, sourceUrl: null, brightness: 100, isCustom: false };
}
background.brightness = clampBrightness(background.brightness);

function clampBrightness(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 100;
  return Math.min(200, Math.max(60, Math.round(n)));
}

function persistProbes() { saveJson(PROBES_FILE, probes); }
function persistBackground() { saveJson(BACKGROUND_FILE, background); }

// Check counts reset to zero at midnight (Asia/Shanghai) each day.
// Checked lazily on every API request, so the reset lands within one
// poll interval after midnight even for a long-running process.
function todayKey() {
  return new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Shanghai", year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date());
}
let countDate = loadJson(DAILY_COUNT_FILE, null);
function maybeResetDailyCounts() {
  const today = todayKey();
  if (countDate && countDate.date === today) return;
  probes.forEach((p) => { p.checkCount = 0; });
  countDate = { date: today };
  persistProbes();
  saveJson(DAILY_COUNT_FILE, countDate);
}
maybeResetDailyCounts();

// Round schedule settings: the full-round interval (server-side
// single source of truth, changed only by an explicit interval
// save) and the last FULL round's time. Single-probe checks never
// move the full-round clock.
const SETTINGS_FILE = path.join(DATA_DIR, "settings.json");
function clampIntervalMs(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 30000;
  return Math.min(300000, Math.max(10000, Math.round(n)));
}
const settingsRaw = loadJson(SETTINGS_FILE, null);
const settingsObj = settingsRaw && typeof settingsRaw === "object" ? settingsRaw : {};
let pollIntervalMs = clampIntervalMs(settingsObj.pollIntervalMs);
let lastFullRoundAt = typeof settingsObj.lastFullRoundAt === "string" ? settingsObj.lastFullRoundAt : null;
function persistSettings() { saveJson(SETTINGS_FILE, { pollIntervalMs, lastFullRoundAt }); }
function lastFullRoundMs() {
  const t = lastFullRoundAt ? Date.parse(lastFullRoundAt) : NaN;
  if (Number.isFinite(t)) return t;
  let latest = 0;
  for (const p of probes) {
    const x = p.lastCheckAt ? Date.parse(p.lastCheckAt) : 0;
    if (x > latest) latest = x;
  }
  return latest;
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

// ---------- TCP / TLS stages (real sockets) ----------

function tcpConnect(ip, port, timeoutMs) {
  return new Promise((resolve) => {
    const started = Date.now();
    const sock = net.connect({ host: ip, port });
    const t = setTimeout(() => { sock.destroy(); resolve({ ok: false, latencyMs: Date.now() - started, error: "TCP connect timeout" }); }, timeoutMs);
    sock.once("connect", () => { clearTimeout(t); resolve({ ok: true, latencyMs: Date.now() - started, socket: sock }); });
    sock.once("error", (e) => { clearTimeout(t); resolve({ ok: false, latencyMs: Date.now() - started, error: e.code || e.message }); });
  });
}

// Try (ip, 443) for the first few resolved IPs, then (first ip, 80),
// mirroring the Worker's capped candidate list so node verdicts judge
// the same way. On success the open socket is returned for the
// TLS/HTTP stage; the caller owns it and must destroy it
// (httpOverSocket does so when it finishes).
async function tcpConnectStage(ips) {
  const candidates = ips.slice(0, 3).map((ip) => ({ ip, port: 443 }));
  if (ips.length) candidates.push({ ip: ips[0], port: 80 });
  let lastError = "no candidate";
  let lastMs = null;
  for (const { ip, port } of candidates) {
    const r = await tcpConnect(ip, port, TCP_TIMEOUT_MS);
    if (r.ok) return { available: true, ok: true, latencyMs: r.latencyMs, port, ip, socket: r.socket, error: null };
    lastError = r.error;
    lastMs = r.latencyMs;
  }
  return { available: true, ok: false, latencyMs: lastMs, port: null, ip: null, socket: null, error: lastError };
}

// Certificate name matching (RFC 6125): an exact name matches,
// and a "*.example" entry matches exactly one left-most label
// ("a.example" yes, "a.b.example" no). The previous check was a
// plain substring test, which wrongly rejected every wildcard
// cert — e.g. "*.doc.hidns.vip" does cover "lrt.doc.hidns.vip".
function certNameMatches(names, servername) {
  const host = String(servername || "").toLowerCase();
  for (const raw of names) {
    const n = String(raw || "").toLowerCase();
    if (!n) continue;
    if (n === host) return true;
    if (n.startsWith("*.")) {
      const suffix = n.slice(2);
      if (host.endsWith("." + suffix)) {
        const left = host.slice(0, host.length - suffix.length - 1);
        if (left && !left.includes(".")) return true;
      }
    }
  }
  return false;
}

function tlsHandshake(socket, servername, timeoutMs) {
  return new Promise((resolve) => {
    const started = Date.now();
    let settled = false;
    const done = (r) => { if (settled) return; settled = true; clearTimeout(t); resolve(r); };
    const t = setTimeout(() => { try { socket.destroy(); } catch { /* ignore */ } done({ ok: false, latencyMs: Date.now() - started, error: "TLS handshake timeout" }); }, timeoutMs);
    let tlsSock;
    try {
      tlsSock = tls.connect({ socket, servername, rejectUnauthorized: false });
    } catch (e) {
      clearTimeout(t);
      return done({ ok: false, latencyMs: Date.now() - started, error: e.message });
    }
    tlsSock.once("secureConnect", () => {
      const cert = tlsSock.getPeerCertificate(true) || {};
      const days = cert.valid_to ? Math.round((Date.parse(cert.valid_to) - Date.now()) / 86400000) : null;
      const san = cert.subjectaltname || "";
      const names = san.split(",").map((x) => x.trim()).filter((x) => x.startsWith("DNS:")).map((x) => x.slice(4));
      if (cert.subject && cert.subject.CN) names.push(cert.subject.CN);
      const sanOk = certNameMatches(names, servername);
      done({ ok: true, latencyMs: Date.now() - started, socket: tlsSock, certDays: days, sanOk });
    });
    tlsSock.once("error", (e) => { clearTimeout(t); done({ ok: false, latencyMs: Date.now() - started, error: e.code || e.message }); });
  });
}

// ---------- HTTP stage over an open socket ----------
// Sends GET / and reads the status line; the latency to the first
// byte is the TTFB. The socket is always destroyed when this finishes.
function httpOverSocket(socket, domain, timeoutMs) {
  return new Promise((resolve) => {
    const started = Date.now();
    let buf = Buffer.alloc(0);
    let ttfbMs = null;
    let statusCode = null;
    let settled = false;
    const done = (r) => {
      if (settled) return;
      settled = true;
      clearTimeout(t);
      try { socket.destroy(); } catch { /* ignore */ }
      resolve({ ...r, ttfbMs, statusCode });
    };
    const t = setTimeout(() => done({ completed: false, error: "HTTP timeout" }), timeoutMs);
    socket.on("data", (chunk) => {
      if (ttfbMs === null) ttfbMs = Date.now() - started;
      buf = Buffer.concat([buf, chunk]);
      const s = buf.toString("latin1");
      const m = s.match(/^HTTP\/\d\.\d (\d{3})/);
      if (m) statusCode = Number(m[1]);
      if (statusCode !== null && s.indexOf("\r\n\r\n") !== -1) done({ completed: true, error: null });
      if (buf.length > 65536 && statusCode === null) done({ completed: false, error: "no-status-line" });
    });
    socket.once("error", (e) => done({ completed: false, error: e.code || e.message }));
    socket.once("end", () => done({ completed: statusCode !== null, error: statusCode === null ? "closed-no-response" : null }));
    socket.write("GET / HTTP/1.1\r\nHost: " + domain + "\r\nUser-Agent: domain-probe\r\nAccept: */*\r\nConnection: close\r\n\r\n");
  });
}

// Layered judgement (dominpro.md, same as the Worker version):
// DNS -> TCP -> TLS -> HTTP, short-circuiting at the first failed
// stage. Unlike the Worker, this version inspects the real TLS
// certificate (expiry + SAN) and attaches CERT_EXPIRING when 30 or
// fewer days remain, even when HTTP is healthy.
// bands is the probe's resolved band table (resolveLatencyBands).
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
  let certDays = null;
  let certExpiring = false;
  let tcp = null;
  let tlsStage = { ok: null, latencyMs: null, certDays: null, error: null };
  let http = null;
  let httpScheme = null;

  const finish = () => ({
    domain,
    status,
    reason,
    failureStage,
    stageTimings,
    certDays,
    certExpiring,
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
      tls: tlsStage,
      http: http ? { ok: http.completed, scheme: httpScheme, statusCode: http.statusCode, latencyMs: http.ttfbMs, error: http.error } : null,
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
    status = "offline";
    reason = anyNxdomain
      ? "NXDOMAIN: no A/AAAA/CNAME record"
      : anyServfail
        ? "SERVFAIL: no A/AAAA/CNAME record"
        : "No A/AAAA/CNAME record";
    failureStage = "DNS";
    return finish();
  }

  // Stage 2: TCP to the resolved IP(s).
  tcp = await tcpConnectStage(ips);
  stageTimings.tcpMs = tcp.latencyMs;
  if (tcp.ok === false) {
    status = "offline";
    reason = "TCP connect failed: " + (tcp.error || "unreachable");
    failureStage = "TCP";
    return finish();
  }

  // Stage 3: TLS handshake on the open socket (443 only). The socket
  // is destroyed here on failure; on success it moves to the HTTP stage.
  if (tcp.port === 443) {
    const hs = await tlsHandshake(tcp.socket, domain, TLS_TIMEOUT_MS);
    stageTimings.tlsMs = hs.latencyMs;
    tlsStage = { ok: hs.ok, latencyMs: hs.latencyMs, certDays: hs.certDays != null ? hs.certDays : null, error: hs.error || null };
    if (!hs.ok) {
      status = "offline";
      reason = "TLS handshake failed: " + (hs.error || "unreachable");
      failureStage = "TLS";
      return finish();
    }
    certDays = hs.certDays;
    if (certDays !== null && certDays <= 0) {
      try { hs.socket.destroy(); } catch { /* ignore */ }
      status = "offline";
      reason = "TLS certificate expired";
      failureStage = "TLS";
      return finish();
    }
    if (!hs.sanOk) {
      try { hs.socket.destroy(); } catch { /* ignore */ }
      status = "offline";
      reason = "TLS certificate does not match this domain";
      failureStage = "TLS";
      return finish();
    }
    certExpiring = certDays !== null && certDays <= 30;
    httpScheme = "https";
    http = await httpOverSocket(hs.socket, domain, FETCH_TIMEOUT_MS);
  } else {
    // Port 80 only: plain HTTP, no TLS stage.
    httpScheme = "http";
    http = await httpOverSocket(tcp.socket, domain, FETCH_TIMEOUT_MS);
  }
  stageTimings.ttfbMs = http.ttfbMs;
  httpStatus = http.statusCode;

  // Stage 4: the request itself must complete...
  if (!http.completed) {
    status = "offline";
    reason = "HTTP request failed: " + (http.error || "unreachable");
    failureStage = "HTTP";
    return finish();
  }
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
  // ...and the status must be 200 or an explicit 301/302.
  if (!HTTP_ALLOWED_STATUSES.includes(http.statusCode)) {
    status = "offline";
    reason = "HTTP status " + http.statusCode + " not allowed";
    failureStage = "HTTP";
    return finish();
  }

  const level = stageLatencyLevel(stageTimings, bands);
  status = level === "none" && !certExpiring ? "online" : "degraded";
  reason = "Stages passed: DNS " + methods.join("/") + ", TCP " + (tcp.port || "?") + ", " + (httpScheme === "https" ? "TLS" : "plain HTTP") + ", HTTP " + http.statusCode;
  if (certExpiring) reason += ", CERT_EXPIRING";
  else if (level !== "none") reason += ", latency " + level;
  return finish();
}

function applyResult(probe, result) {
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
  // Same streak rules as the Worker version (used for display history
  // here; the Node version sends no alerts).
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
  return previous !== result.status ? { domain: probe.domain, from: previous, to: result.status, at: result.checkedAt, stage: result.failureStage, reason: result.reason } : null;
}

// Daily history stats (same shape as the Worker version):
// one aggregate per probe per day, keyed "daily:<domain>:<date>".
let dailyStats = loadJson(DAILY_STATS_FILE, {});
if (!dailyStats || typeof dailyStats !== "object" || Array.isArray(dailyStats)) dailyStats = {};
function persistDailyStats() { saveJson(DAILY_STATS_FILE, dailyStats); }
function dateKeyDaysAgo(n) {
  return new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Shanghai", year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date(Date.now() - n * 86400000));
}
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
function sanitizeDailyRec(raw) {
  const r = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  const num = (v) => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : 0);
  const stage = (v) => ({ sum: num(v && v.sum), n: Math.floor(num(v && v.n)) });
  const stages = r.stages && typeof r.stages === "object" ? r.stages : {};
  const out = { checks: num(r.checks), up: num(r.up), sumMs: num(r.sumMs), samples: num(r.samples), stages: {} };
  for (const key of STAGE_KEYS) out.stages[key] = stage(stages[key]);
  return out;
}
function recordDailyStats(results) {
  try {
    const date = todayKey();
    let changed = false;
    for (const result of results) {
      if (!result || result.status === "unknown") continue;
      const probe = probes.find((p) => p.domain === result.domain);
      if (!probe || probe.paused) continue;
      const key = "daily:" + result.domain + ":" + date;
      const rec = sanitizeDailyRec(dailyStats[key] || {});
      rec.checks += 1;
      if (result.status === "online" || result.status === "degraded") rec.up += 1;
      if (typeof result.latencyMs === "number" && Number.isFinite(result.latencyMs)) { rec.sumMs += result.latencyMs; rec.samples += 1; }
      const tm = result.stageTimings;
      if (tm && typeof tm === "object") {
        for (const key of STAGE_KEYS) {
          const v = tm[key];
          if (typeof v === "number" && Number.isFinite(v) && v >= 0) { rec.stages[key].sum += v; rec.stages[key].n += 1; }
        }
      }
      dailyStats[key] = rec;
      changed = true;
    }
    if (changed) persistDailyStats();
  } catch { /* stats are best-effort */ }
}
function readDailyStats(domain, days) {
  const rows = [];
  for (let i = days - 1; i >= 0; i--) {
    const date = dateKeyDaysAgo(i);
    const rec = sanitizeDailyRec(dailyStats["daily:" + domain + ":" + date] || {});
    rows.push({
      date,
      checks: rec.checks,
      up: rec.up,
      sumMs: rec.sumMs,
      samples: rec.samples,
      stages: rec.stages,
      availability: rec.checks ? Math.round((rec.up / rec.checks) * 1000) / 10 : null,
      avgLatencyMs: rec.samples ? Math.round(rec.sumMs / rec.samples) : null,
      stageAvgMs: stageAverages(rec.stages),
    });
  }
  return rows;
}
let lastStatsPrune = null;
function pruneDailyStats() {
  try {
    const today = todayKey();
    if (lastStatsPrune === today) return;
    lastStatsPrune = today;
    const cutoff = dateKeyDaysAgo(35);
    let changed = false;
    for (const k of Object.keys(dailyStats)) {
      if (k.startsWith("daily:") && k.slice(k.lastIndexOf(":") + 1) < cutoff) { delete dailyStats[k]; changed = true; }
    }
    if (changed) persistDailyStats();
  } catch { /* pruning is best-effort */ }
}

async function runProbeRound(domains) {
  const targets = (domains && domains.length ? domains : probes.filter((p) => !p.paused).map((p) => p.domain))
    .map((d) => probes.find((p) => p.domain === d))
    .filter(Boolean)
    .filter((p) => !p.paused);
  const events = [];
  // One probe must never kill the round: an unexpected throw is
  // recorded as "unknown", same as the Worker version.
  const results = await Promise.all(targets.map(async (probe) => {
    const t0 = Date.now();
    let result;
    try {
      result = await probeDomain(probe.domain, resolveLatencyBands(probe));
    } catch (err) {
      result = {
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
      };
    }
    const ev = applyResult(probe, result);
    if (ev) events.push(ev);
    return result;
  }));
  persistProbes();
  recordDailyStats(results);
  return { results, events };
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
    failureStage: p.failureStage || null,
    stageTimings: p.stageTimings || null,
    certDays: p.certDays != null ? p.certDays : null,
    certExpiring: p.certExpiring === true,
    latencyLevel: p.latencyLevel || "none",
    latencyBands: p.latencyBands || null,
    maintenanceUntil: typeof p.maintenanceUntil === "number" ? p.maintenanceUntil : null,
    history: p.history,
    lastResult: p.lastResult,
  };
}

// ---------- Background handling ----------

function imageMimeFromBytes(buf) {
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return "image/jpeg";
  if (buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return "image/png";
  if (buf.length >= 12 && buf.slice(0, 4).toString("ascii") === "RIFF" && buf.slice(8, 12).toString("ascii") === "WEBP") return "image/webp";
  return null;
}

async function setBackgroundFromUrl(urlString) {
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
  const contentType = (res.headers.get("content-type") || "").toLowerCase();
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.length > MAX_IMAGE_BYTES) throw new Error("Image is larger than 10MB");
  const mime = imageMimeFromBytes(buf) || (contentType.includes("jpeg") ? "image/jpeg" : contentType.includes("png") ? "image/png" : contentType.includes("webp") ? "image/webp" : null);
  if (!mime || !["image/jpeg", "image/png", "image/webp"].includes(mime)) throw new Error("Not a JPG/PNG/WebP image");
  background = {
    imageUrl: "data:" + mime + ";base64," + buf.toString("base64"),
    sourceUrl: urlString,
    brightness: background.brightness,
    isCustom: true,
  };
  persistBackground();
  return background;
}

// ---------- HTTP server ----------

function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { "Content-Type": "application/json; charset=utf-8", "Content-Length": Buffer.byteLength(body) });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > 16 * 1024 * 1024) { reject(new Error("Body too large")); req.destroy(); return; }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function normalizeDomain(raw) {
  if (typeof raw !== "string") return null;
  let d = raw.trim().toLowerCase();
  d = d.replace(/^https?:\/\//, "").replace(/^www\./, "");
  d = d.split("/")[0].split("?")[0].split("#")[0].split(":")[0];
  if (!d || d.length > 253 || !/^[a-z0-9._-]+$/.test(d) || !d.includes(".")) return null;
  return d;
}

// Config backup: same file format as the Worker version. This local
// server has no management password and no alert settings, so export
// omits alertSettings and import ignores them (and events/countDate)
// when present in a Worker backup. Probes restore as configuration
// only (domain + paused); live counters restart fresh.
function buildConfigBackup() {
  return {
    version: 1,
    app: "domain-probe-monitoring",
    exportedAt: new Date().toISOString(),
    probes: probes.map((p) => ({ domain: p.domain, paused: p.paused === true, ...(p.latencyBands ? { latencyBands: p.latencyBands } : {}) })),
    settings: { pollIntervalMs },
    background,
  };
}

function validateConfigBackup(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) return { error: "Invalid backup file" };
  if (body.version !== 1) return { error: "Unsupported backup version" };
  if (!Array.isArray(body.probes)) return { error: "Backup has no probe list" };
  const seen = new Set();
  const list = [];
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
    list.push(p);
  }
  if (!list.length) return { error: "Backup has no valid probes" };
  const data = { probes: list.slice(0, MAX_PROBES), dropped };
  if (body.settings !== undefined && body.settings && typeof body.settings === "object") {
    data.settings = { pollIntervalMs: clampIntervalMs(body.settings.pollIntervalMs) };
  }
  if (body.background !== undefined) {
    const raw = body.background;
    const bg = {
      imageUrl: raw && typeof raw.imageUrl === "string" ? raw.imageUrl : null,
      sourceUrl: raw && typeof raw.sourceUrl === "string" ? raw.sourceUrl : null,
      brightness: clampBrightness(raw && raw.brightness),
      isCustom: !!(raw && raw.isCustom === true),
    };
    if (bg.imageUrl && bg.imageUrl.startsWith("data:")) {
      const b64 = bg.imageUrl.split(",")[1] || "";
      if (Math.floor((b64.length * 3) / 4) > MAX_IMAGE_BYTES) return { error: "Backup background image is larger than 10MB" };
    }
    data.background = bg;
  }
  return { data };
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://localhost");
    const pathname = url.pathname;
    if (pathname.startsWith("/api/")) maybeResetDailyCounts();

    if (req.method === "GET" && (pathname === "/" || pathname === "/index.html")) {
      const html = fs.readFileSync(path.join(ROOT, "index.html"), "utf8");
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(html);
      return;
    }

    if (pathname === "/api/probes" && req.method === "GET") {
      sendJson(res, 200, { probes: probes.map(publicProbe), serverNow: new Date().toISOString(), pollIntervalMs, lastFullRoundAt: lastFullRoundAt || null, nextRoundAt: lastFullRoundAt ? new Date(Date.parse(lastFullRoundAt) + pollIntervalMs).toISOString() : null });
      return;
    }

    if (pathname === "/api/probes" && req.method === "POST") {
      const body = JSON.parse(await readBody(req) || "{}");
      const rawList = [];
      if (typeof body.domain === "string") rawList.push(body.domain);
      if (typeof body.domains === "string") rawList.push(...body.domains.split(/[\s,;]+/));
      if (Array.isArray(body.domains)) rawList.push(...body.domains);
      const added = [];
      const invalid = [];
      for (const raw of rawList) {
        const d = normalizeDomain(raw);
        if (!d) { if (String(raw || "").trim()) invalid.push(String(raw)); continue; }
        if (probes.some((p) => p.domain === d)) continue;
        if (probes.length >= MAX_PROBES) { invalid.push(d + " (limit 20)"); continue; }
        const p = newProbe(d);
        probes.push(p);
        added.push(d);
      }
      persistProbes();
      sendJson(res, 200, { added, invalid, probes: probes.map(publicProbe) });
      return;
    }

    if (pathname === "/api/probes/remove" && req.method === "POST") {
      const body = JSON.parse(await readBody(req) || "{}");
      const d = normalizeDomain(body.domain);
      probes = probes.filter((p) => p.domain !== d);
      persistProbes();
      sendJson(res, 200, { probes: probes.map(publicProbe) });
      return;
    }

    // Per-domain latency bands (same rules as the Worker version;
    // this server has no management password, so no auth gate).
    if (pathname === "/api/probes/bands" && req.method === "POST") {
      const body = JSON.parse(await readBody(req) || "{}");
      const d = normalizeDomain(body.domain);
      const p = probes.find((x) => x.domain === d);
      if (!p) { sendJson(res, 404, { error: "Unknown domain" }); return; }
      if (body.latencyBands !== undefined) {
        const parsed = parseLatencyBands(body.latencyBands);
        if (parsed === undefined) { sendJson(res, 400, { error: "Invalid latency bands: each stage needs [warning, critical] with 0 < warning < critical" }); return; }
        p.latencyBands = parsed && Object.keys(parsed).length ? parsed : null;
        persistProbes();
      }
      sendJson(res, 200, { probes: probes.map(publicProbe) });
      return;
    }

    if (pathname === "/api/probes/maintenance" && req.method === "POST") {
      const body = JSON.parse(await readBody(req) || "{}");
      const d = normalizeDomain(body.domain);
      const p = probes.find((x) => x.domain === d);
      if (!p) { sendJson(res, 404, { error: "Unknown domain" }); return; }
      if (body.minutes !== undefined) {
        if (body.minutes === null || body.minutes === 0) {
          p.maintenanceUntil = null;
        } else if (typeof body.minutes !== "number" || !Number.isFinite(body.minutes) || body.minutes < 1 || body.minutes > 1440) {
          sendJson(res, 400, { error: "Invalid maintenance window: minutes must be 1..1440, or 0/null to clear" }); return;
        } else {
          p.maintenanceUntil = Date.now() + Math.round(body.minutes * 60000);
        }
        persistProbes();
      }
      sendJson(res, 200, { probes: probes.map(publicProbe) });
      return;
    }

    if (pathname === "/api/probes/pause" && req.method === "POST") {
      const body = JSON.parse(await readBody(req) || "{}");
      const d = normalizeDomain(body.domain);
      const p = probes.find((x) => x.domain === d);
      if (p) p.paused = body.paused !== false;
      persistProbes();
      sendJson(res, 200, { probes: probes.map(publicProbe) });
      return;
    }

    if (pathname === "/api/probes/pause-all" && req.method === "POST") {
      const body = JSON.parse(await readBody(req) || "{}");
      for (const p of probes) p.paused = body.paused !== false;
      persistProbes();
      sendJson(res, 200, { probes: probes.map(publicProbe) });
      return;
    }

    if (pathname === "/api/probes/order" && req.method === "POST") {
      const body = JSON.parse(await readBody(req) || "{}");
      if (Array.isArray(body.order)) {
        const wanted = body.order.map(normalizeDomain).filter(Boolean);
        const byDomain = new Map(probes.map((p) => [p.domain, p]));
        const reordered = [];
        for (const d of wanted) {
          const p = byDomain.get(d);
          if (p && !reordered.includes(p)) reordered.push(p);
        }
        for (const p of probes) if (!reordered.includes(p)) reordered.push(p);
        probes = reordered;
        persistProbes();
      }
      sendJson(res, 200, { probes: probes.map(publicProbe) });
      return;
    }

    if (pathname === "/api/probes/check" && req.method === "POST") {
      const body = JSON.parse(await readBody(req) || "{}");
      // Bare { intervalMs } saves only (see the Worker comment):
      // tick and button requests never rewrite the stored interval.
      const isIntervalSave = body.intervalMs !== undefined && body.force === undefined && body.domain === undefined;
      if (isIntervalSave) {
        const iv = clampIntervalMs(body.intervalMs);
        if (iv !== pollIntervalMs) { pollIntervalMs = iv; persistSettings(); }
      }
      const domains = body.domain ? [normalizeDomain(body.domain)].filter(Boolean) : null;
      const force = body.force === true || !!body.domain;
      const fullRound = !domains;
      // Due-gate on the last FULL round. The claim timestamp is set
      // synchronously before probing, so concurrent requests in this
      // single process cannot both run the same due round.
      if (!force && Date.now() - lastFullRoundMs() < pollIntervalMs) {
        sendJson(res, 200, { results: [], events: [], skipped: true, probes: probes.map(publicProbe) });
        return;
      }
      // Stamp the full-round clock at the round's START (see the
      // Worker comment): the interval is the period between round
      // starts, so the countdown never sits at 0 while a slow round
      // is still running. A failed round rolls the stamp back so it
      // never consumes its interval.
      const prevLastFull = lastFullRoundAt;
      if (fullRound) {
        lastFullRoundAt = new Date().toISOString();
        persistSettings();
      }
      try {
        const { results, events } = await runProbeRound(domains);
        sendJson(res, 200, { results, events, skipped: false, probes: probes.map(publicProbe) });
      } catch (e) {
        if (fullRound) {
          lastFullRoundAt = prevLastFull;
          persistSettings();
        }
        sendJson(res, 500, { error: String((e && e.message) || e) });
      }
      return;
    }

    if (pathname === "/api/stats" && req.method === "GET") {
      pruneDailyStats();
      const domain = normalizeDomain(url.searchParams.get("domain"));
      if (!domain) { sendJson(res, 400, { error: "domain is required" }); return; }
      const days = Math.min(31, Math.max(1, parseInt(url.searchParams.get("days") || "30", 10) || 30));
      const rows = readDailyStats(domain, days);
      let checks = 0, up = 0, sumMs = 0, samples = 0;
      const stageSums = {};
      for (const key of STAGE_KEYS) stageSums[key] = { sum: 0, n: 0 };
      const series = rows.map((r) => {
        checks += r.checks; up += r.up; sumMs += r.sumMs; samples += r.samples;
        for (const key of STAGE_KEYS) { stageSums[key].sum += r.stages[key].sum; stageSums[key].n += r.stages[key].n; }
        return { date: r.date, checks: r.checks, up: r.up, availability: r.availability, avgLatencyMs: r.avgLatencyMs, stageAvgMs: r.stageAvgMs };
      });
      sendJson(res, 200, {
        domain,
        days,
        checks,
        up,
        availability: checks ? Math.round((up / checks) * 1000) / 10 : null,
        avgLatencyMs: samples ? Math.round(sumMs / samples) : null,
        stageAvgMs: stageAverages(stageSums),
        series,
      });
      return;
    }

    if (pathname === "/api/background" && req.method === "GET") {
      sendJson(res, 200, {
        imageUrl: background.isCustom ? background.imageUrl : DEFAULT_BACKGROUND_URL,
        sourceUrl: background.sourceUrl,
        brightness: background.brightness,
        isCustom: background.isCustom,
        defaultUrl: DEFAULT_BACKGROUND_URL,
      });
      return;
    }

    if (pathname === "/api/background" && req.method === "POST") {
      const body = JSON.parse(await readBody(req) || "{}");
      if (body.brightness !== undefined) background.brightness = clampBrightness(body.brightness);
      if (typeof body.url === "string" && body.url.trim()) {
        await setBackgroundFromUrl(body.url.trim());
      } else if (typeof body.dataUrl === "string" && body.dataUrl.trim()) {
        const m = body.dataUrl.match(/^data:(image\/(jpeg|png));base64,(.+)$/);
        if (!m) { sendJson(res, 400, { error: "Upload must be a JPG/PNG data URL" }); return; }
        const buf = Buffer.from(m[3], "base64");
        if (buf.length > MAX_IMAGE_BYTES) { sendJson(res, 400, { error: "Image is larger than 10MB" }); return; }
        const mime = imageMimeFromBytes(buf);
        if (mime !== "image/jpeg" && mime !== "image/png") { sendJson(res, 400, { error: "Upload must be a real JPG/PNG image" }); return; }
        background = { imageUrl: "data:" + mime + ";base64," + buf.toString("base64"), sourceUrl: null, brightness: background.brightness, isCustom: true };
      }
      persistBackground();
      sendJson(res, 200, { imageUrl: background.isCustom ? background.imageUrl : DEFAULT_BACKGROUND_URL, sourceUrl: background.sourceUrl, brightness: background.brightness, isCustom: background.isCustom, defaultUrl: DEFAULT_BACKGROUND_URL });
      return;
    }

    if (pathname === "/api/background/reset" && req.method === "POST") {
      background = { imageUrl: null, sourceUrl: null, brightness: 100, isCustom: false };
      persistBackground();
      sendJson(res, 200, { imageUrl: DEFAULT_BACKGROUND_URL, sourceUrl: null, brightness: 100, isCustom: false, defaultUrl: DEFAULT_BACKGROUND_URL });
      return;
    }

    if (pathname === "/api/config/export" && req.method === "GET") {
      sendJson(res, 200, buildConfigBackup());
      return;
    }

    if (pathname === "/api/config/import" && req.method === "POST") {
      let body;
      try {
        body = JSON.parse(await readBody(req) || "{}");
      } catch {
        sendJson(res, 400, { error: "Invalid JSON" });
        return;
      }
      const checked = validateConfigBackup(body);
      if (checked.error) { sendJson(res, 400, { error: checked.error }); return; }
      const d = checked.data;
      probes = d.probes;
      persistProbes();
      if (d.settings) { pollIntervalMs = d.settings.pollIntervalMs; persistSettings(); }
      if (d.background) { background = d.background; persistBackground(); }
      sendJson(res, 200, { ok: true, restored: { probes: d.probes.length, dropped: d.dropped, alerts: "unchanged" } });
      return;
    }

    sendJson(res, 404, { error: "Not found" });
  } catch (err) {
    sendJson(res, 500, { error: err && err.message ? err.message : String(err) });
  }
});

// Reporter mode (multi-node phase 1): instead of serving the page,
// this process follows the central Worker's probe list and uploads
// its own round results once per REPORT_INTERVAL_MS. The probe list
// is the single source of truth on the Worker (managed from the
// page), so the reporter re-syncs it before every round.
//   REPORT_MODE=1 REPORT_URL=https://est.cloudknow.cc.cd \
//   NODE_ID=frankfurt NODE_TOKEN=<issued token> node server.js
async function syncProbesFromCentral(baseUrl) {
  const res = await fetch(baseUrl + "/api/probes");
  if (!res.ok) throw new Error("central GET /api/probes failed: HTTP " + res.status);
  const data = await res.json();
  const list = Array.isArray(data.probes) ? data.probes : [];
  const next = [];
  for (const p of list) {
    const domain = normalizeDomain(p && p.domain);
    if (!domain) continue;
    const existing = probes.find((x) => x.domain === domain);
    const bands = parseLatencyBands(p.latencyBands);
    const maintenanceUntil = typeof p.maintenanceUntil === "number" && Number.isFinite(p.maintenanceUntil) ? p.maintenanceUntil : null;
    next.push({ ...(existing || newProbe(domain)), domain, paused: p.paused === true, latencyBands: bands && Object.keys(bands).length ? bands : null, maintenanceUntil });
  }
  probes = next.slice(0, MAX_PROBES);
  persistProbes();
}

async function reportOnce(baseUrl, nodeId, token) {
  await syncProbesFromCentral(baseUrl);
  const { results } = await runProbeRound(null);
  const body = {
    nodeId,
    reportedAt: new Date().toISOString(),
    results: results.map((r) => ({
      domain: r.domain,
      status: r.status,
      failureStage: r.failureStage || null,
      reason: typeof r.reason === "string" ? r.reason : null,
      latencyMs: r.latencyMs,
      stageTimings: r.stageTimings || null,
      checkedAt: r.checkedAt,
    })),
  };
  const res = await fetch(baseUrl + "/api/nodes/report", {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-node-token": token },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error("report upload failed: HTTP " + res.status + " " + (await res.text()).slice(0, 200));
  console.log(new Date().toISOString(), "reported", results.length, "results as", nodeId);
}

async function startReporter() {
  const baseUrl = (process.env.REPORT_URL || "").replace(/\/+$/, "");
  const nodeId = (process.env.NODE_ID || "node-1").trim() || "node-1";
  const token = process.env.NODE_TOKEN || "";
  const intervalMs = Math.max(10000, Number(process.env.REPORT_INTERVAL_MS || 60000) || 60000);
  if (!baseUrl || !/^https?:\/\//.test(baseUrl)) {
    console.error("REPORT_URL must be set to the central page URL, e.g. https://est.cloudknow.cc.cd");
    process.exit(1);
  }
  if (!token) {
    console.error("NODE_TOKEN must be set to the token issued from the page (Nodes panel).");
    process.exit(1);
  }
  console.log("Reporter mode: node", nodeId, "->", baseUrl, "every", intervalMs, "ms");
  let stopped = false;
  const stop = () => { stopped = true; };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  while (!stopped) {
    try {
      await reportOnce(baseUrl, nodeId, token);
    } catch (err) {
      console.error(new Date().toISOString(), "reporter cycle failed:", (err && err.message) || err);
    }
    if (stopped) break;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  console.log("Reporter stopped.");
}

if (require.main === module) {
  if (process.env.REPORT_MODE === "1") {
    startReporter();
  } else {
    server.listen(PORT, "0.0.0.0", () => {
      console.log("Domain Probe Monitoring listening on http://localhost:" + PORT);
    });
  }
}

module.exports = { server, probeDomain, DNS_TYPES, certNameMatches };
