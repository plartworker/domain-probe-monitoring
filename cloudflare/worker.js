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
const DNS_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SRV"];
const MAX_PROBES = 20;
const DEFAULT_BACKGROUND_URL = "https://heixmi.com/wp-content/uploads/2025/06/19.jpg";
const MAX_IMAGE_BYTES = 10 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 8000;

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
  const probes = raw.map((p) => ({ ...newProbe(p.domain), ...p, history: Array.isArray(p.history) ? p.history.slice(-40) : [] }));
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

async function loadState(env) {
  const byKey = {};
  try {
    const rows = await env.PROBE_DB.prepare("SELECT key, value FROM kv_store").all();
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
    background: normalizeBackground(backgroundRaw),
    countDate,
    events: Array.isArray(eventsRaw) ? eventsRaw.slice(0, 50) : [],
    alertSettings: normalizeAlertSettings(alertRaw),
    passwordSet: !!(passwordSalt && passwordHash),
    passwordSalt,
    passwordHash,
    pollIntervalMs: clampIntervalMs(settingsRaw && settingsRaw.pollIntervalMs),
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

async function saveEvents(env, events) {
  await dbPut(env, "events", JSON.stringify(events.slice(0, 50)));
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

const STATUS_LABEL_ZH = { online: "在线", degraded: "降级", offline: "离线", unknown: "未知" };

function formatAlertText(events) {
  const lines = events.map((e) => {
    const t = new Intl.DateTimeFormat("zh-CN", { timeZone: "Asia/Shanghai", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }).format(new Date(e.at));
    return e.domain + ": " + (STATUS_LABEL_ZH[e.from] || e.from) + " → " + (STATUS_LABEL_ZH[e.to] || e.to) + " (" + t + ")";
  });
  return "[域名探针提醒]\n" + lines.join("\n");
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

// Only outage and recovery transitions alert, so the first probe of a
// new domain (unknown → online) does not spam.
async function sendAlerts(env, settings, events) {
  const relevant = events.filter((e) => e.to === "offline" || e.from === "offline");
  if (!relevant.length) return false;
  return sendAlertText(settings, formatAlertText(relevant));
}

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

// ---------- HTTP(S) reachability ----------

async function checkHttp(domain) {
  const started = Date.now();
  const attempts = [];
  for (const scheme of ["https", "http"]) {
    const url = scheme + "://" + domain + "/";
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), FETCH_TIMEOUT_MS);
    try {
      const res = await fetch(url, { method: "GET", redirect: "manual", signal: ctrl.signal });
      // Drain/ignore body so the connection can close promptly.
      if (res.body && typeof res.body.cancel === "function") {
        try { await res.body.cancel(); } catch { /* ignore */ }
      }
      clearTimeout(t);
      return {
        ok: true,
        scheme,
        statusCode: res.status,
        latencyMs: Date.now() - started,
        error: null,
        attempts,
      };
    } catch (err) {
      clearTimeout(t);
      attempts.push({ scheme, error: err && err.message ? err.message : String(err) });
    }
  }
  return { ok: false, scheme: null, statusCode: null, latencyMs: Date.now() - started, error: attempts.length ? attempts[attempts.length - 1].error : "HTTP check failed", attempts };
}

// ---------- One probe round ----------

async function probeDomain(domain) {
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
  let dnsChannelFailed = true; // true only if every type failed at the channel level
  let anyDnsChannelError = false;
  for (const type of DNS_TYPES) {
    const r = dnsResults[type];
    if (r.error !== null) anyDnsChannelError = true;
    if (r.error === null) {
      dnsChannelFailed = false;
      if (r.status === 3) anyNxdomain = true;
      if (r.answers.length > 0) {
        anyHit = true;
        methods.push(type);
        for (const a of r.answers) targets.push(a.data);
      }
    }
  }

  const http = await checkHttp(domain);
  const latencyMs = Date.now() - started;

  // Judgement (same as the Node version; see README):
  // resolvable means online.
  //  - any DNS hit => online (degraded only if at least one DNS channel
  //    failed while another resolved); HTTP(S) reachability is reported
  //    in the channel details and does not overturn the online verdict.
  //  - NXDOMAIN / no record in all 7 types => offline.
  //  - DNS channels failed => fall back to HTTP(S) reachability.
  let status;
  let reason;
  if (anyHit) {
    status = anyDnsChannelError ? "degraded" : "online";
    reason = "Resolved via " + methods.join(", ") + (targets.length ? " (" + targets.slice(0, 4).join(", ") + ")" : "") + (http.ok ? "; " + http.scheme.toUpperCase() + " reachable" : "; HTTP(S) unreachable") + (anyDnsChannelError ? "; partial DNS channel failure, degraded" : "");
  } else if (dnsChannelFailed) {
    status = http.ok ? "online" : "unknown";
    reason = http.ok
      ? "DNS channels failed; online via " + http.scheme.toUpperCase() + " reachability"
      : "DNS channels failed and HTTP(S) unreachable; cannot confirm";
  } else if (anyNxdomain || !anyHit) {
    status = "offline";
    reason = anyNxdomain ? "NXDOMAIN: no record in A/AAAA/CNAME/MX/NS/TXT/SRV" : "No record in A/AAAA/CNAME/MX/NS/TXT/SRV";
  } else {
    status = "unknown";
    reason = "No conclusive result";
  }

  const firstIp = (() => {
    for (const type of ["A", "AAAA"]) {
      const ans = (dnsResults[type] && dnsResults[type].answers) || [];
      if (ans.length) return ans[0].data;
    }
    return targets.length ? targets[0] : null;
  })();

  return {
    domain,
    status,
    reason,
    resolutionMethods: methods,
    resolvedIp: firstIp,
    targets: targets.slice(0, 8),
    latencyMs,
    checkedAt: new Date().toISOString(),
    channels: {
      dns: dnsResults,
      http: { ok: http.ok, scheme: http.scheme, statusCode: http.statusCode, latencyMs: http.latencyMs, error: http.error, attempts: http.attempts },
    },
  };
}

function applyResult(probe, result) {
  const previous = probe.status;
  probe.status = result.status;
  probe.checkCount += 1;
  probe.lastCheckAt = result.checkedAt;
  probe.resolvedIp = result.resolvedIp;
  probe.resolutionMethods = result.resolutionMethods;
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
  probe.consecutiveFailures = (result.status === "offline" || result.status === "unknown")
    ? probe.consecutiveFailures + 1
    : 0;
  return previous !== result.status ? { domain: probe.domain, from: previous, to: result.status, at: result.checkedAt } : null;
}

async function runProbeRound(state, domains) {
  const targets = (domains && domains.length ? domains : state.probes.filter((p) => !p.paused).map((p) => p.domain))
    .map((d) => state.probes.find((p) => p.domain === d))
    .filter(Boolean)
    .filter((p) => !p.paused);
  const events = [];
  const results = await Promise.all(targets.map(async (probe) => {
    const result = await probeDomain(probe.domain);
    const ev = applyResult(probe, result);
    if (ev) events.push(ev);
    return result;
  }));
  return { results, events };
}

// One round scheduler for every trigger (page timer, manual button,
// Cron). A non-forced round runs only when the configured interval has
// elapsed since the last round, so page polling and the 1-minute Cron
// can never double-count the same round, and the displayed countdown
// (last round + interval) always matches reality. Forced rounds
// (manual check buttons, first check after adding a probe) always run.
function lastRoundMs(state) {
  let latest = 0;
  for (const p of state.probes) {
    const t = p.lastCheckAt ? Date.parse(p.lastCheckAt) : 0;
    if (t > latest) latest = t;
  }
  return latest;
}

async function runDueRound(env, state, domains, force) {
  if (!force && Date.now() - lastRoundMs(state) < state.pollIntervalMs) {
    return { results: [], events: [], skipped: true };
  }
  const out = await runProbeRound(state, domains);
  if (out.results.length) await saveProbes(env, state.probes);
  return { ...out, skipped: false };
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
    headers: { "Content-Type": "image/svg+xml; charset=utf-8", "Cache-Control": "public, max-age=60", "X-Content-Type-Options": "nosniff" },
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
'.badge.offline { background: rgba(254,226,226,.92); color: #991b1b; } .badge.unknown { background: rgba(229,231,235,.92); color: #374151; }\n' +
'.reason { font-size: 1rem; color: #374151; line-height: 1.6; margin-bottom: 6px; }\n' +
'.ip-line { font-size: 0.929rem; color: #4b5563; margin-bottom: 6px; word-break: break-all; }\n' +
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
'var I18N = { zh: { title: "域名探针状态", total: "服务器总数", online: "在线服务器", offline: "离线服务器", updated: "更新于", onlineS: "在线", degradedS: "降级", offlineS: "离线", unknownS: "未知", availability: "可用率", latency: "延迟", checks: "检测次数", lastCheck: "上次检测", resolvedIp: "解析 IP", methods: "解析方式", record: "记录", resolvable: "可解析", resolvedTo: "解析到", etcAddresses: "等 {n} 个地址", noData: "暂无数据", notFound: "没有找到这个域名。", footer: "只读状态页，30 秒自动刷新。", refresh: "刷新" },\n' +
'en: { title: "Domain Probe Status", total: "Total servers", online: "Online servers", offline: "Offline servers", updated: "Updated", onlineS: "Online", degradedS: "Degraded", offlineS: "Offline", unknownS: "Unknown", availability: "Availability", latency: "Latency", checks: "Checks", lastCheck: "Last check", resolvedIp: "Resolved IP", methods: "Resolution methods", record: "record", resolvable: "Resolvable", resolvedTo: "Resolved to", etcAddresses: "({n} addresses)", noData: "No data yet", notFound: "Domain not found.", footer: "Read-only status page, auto-refreshes every 30 seconds.", refresh: "Refresh" } };\n' +
'var params = new URLSearchParams(location.search);\nvar lang = params.get("lang") === "en" ? "en" : (params.get("lang") === "zh" ? "zh" : "zh");\n' +
'try { var saved = localStorage.getItem("probe-lang"); if (!params.get("lang") && (saved === "zh" || saved === "en")) lang = saved; } catch (e) {}\n' +
'var domainFilter = params.get("domain") || "";\nfunction t(k) { return (I18N[lang] && I18N[lang][k]) || I18N.en[k] || k; }\n' +
'function esc(s) { return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/\'/g, "&#39;"); }\n' +
'function dot(s) { return { online: "green", degraded: "amber", offline: "red", unknown: "grey" }[s] || "grey"; }\n' +
'function label(s) { return { online: t("onlineS"), degraded: t("degradedS"), offline: t("offlineS"), unknown: t("unknownS") }[s] || s; }\n' +
'function fmtTime(iso) { var d = new Date(iso); if (isNaN(d)) return "—"; function p(n) { return String(n).padStart(2, "0"); } return p(d.getHours()) + ":" + p(d.getMinutes()) + ":" + p(d.getSeconds()); }\n' +
'function reasonText(p) { var r = p.lastResult; if (!r) return t("noData"); var methods = p.resolutionMethods || []; if ((p.status === "online" || p.status === "degraded") && methods.length) { var targets = r.targets || []; var res = ""; if (targets.length > 1) res = t("resolvedTo") + " " + targets[0] + " " + t("etcAddresses").replace("{n}", String(targets.length)); else if (targets.length === 1) res = t("resolvedTo") + " " + targets[0]; return t("resolvable") + " (" + methods.join(", ") + "): " + res; } return r.reason || ""; }\n' +
'function render(probes) {\n' +
'  var total = probes.length, online = 0, offline = 0;\n' +
'  probes.forEach(function (p) { if (p.status === "online") online++; else if (p.status === "offline") offline++; });\n' +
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
'    var ip = p.resolvedIp ? \'<div class="ip-line">\' + esc(t("resolvedIp")) + ": " + esc(p.resolvedIp) + "</div>" : "";\n' +
'    var meth = methods.length ? \'<div><span class="method">\' + methods.map(function (m) { return esc(m) + " " + esc(t("record")); }).join(\'</span><span class="method">\') + "</span></div>" : "";\n' +
'    card.innerHTML = \'<div class="card-head"><span class="dot \' + dot(p.status) + \'"></span><h2>\' + esc(p.domain) + "</h2>" + \'<span class="badge \' + esc(p.status) + \'">\' + esc(label(p.status)) + "</span></div>" + \'<div class="reason">\' + esc(reasonText(p)) + "</div>" + ip + meth + \'<div class="history">\' + hist + "</div>" + \'<div class="meta-line">\' + esc(t("availability")) + " " + (p.availability == null ? "—" : p.availability + "%") + " &middot; " + esc(t("latency")) + " " + (p.recentLatencyMs == null ? "—" : p.recentLatencyMs + " ms") + " &middot; " + esc(t("checks")) + " " + p.checkCount + " &middot; " + esc(t("lastCheck")) + " " + fmtTime(p.lastCheckAt) + "</div>";\n' +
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

function jsonResponse(obj, statusCode) {
  return new Response(JSON.stringify(obj), {
    status: statusCode || 200,
    headers: { "Content-Type": "application/json; charset=utf-8" },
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
          headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=300" },
        });
      }
      if (pathname === "/badge.svg" && request.method === "GET") {
        if (!env.PROBE_DB) {
          return jsonResponse({ error: "PROBE_DB binding is not configured" }, 500);
        }
        const badgeState = await loadState(env);
        await ensureDailyReset(env, badgeState);
        return badgeResponse(badgeState, url.searchParams);
      }
      if (!pathname.startsWith("/api/")) {
        if (env.ASSETS && typeof env.ASSETS.fetch === "function") {
          return await env.ASSETS.fetch(request);
        }
        return jsonResponse({ error: "Not found" }, 404);
      }

      if (!env.PROBE_DB) {
        return jsonResponse({ error: "PROBE_DB binding is not configured" }, 500);
      }

      const state = await loadState(env);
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
        const authed = state.passwordSet ? await checkPassword(state, requestPassword(request)) : false;
        return jsonResponse({ passwordSet: state.passwordSet, authed });
      }
      if (pathname === "/api/auth/login" && request.method === "POST") {
        const body = await readJsonBody(request);
        if (!state.passwordSet) return jsonResponse({ ok: true, passwordSet: false });
        if (await checkPassword(state, body.password)) return jsonResponse({ ok: true });
        return jsonResponse({ error: "Wrong password" }, 401);
      }
      if (pathname === "/api/auth/password" && request.method === "POST") {
        const body = await readJsonBody(request);
        if (typeof body.newPassword !== "string" || body.newPassword.length < 4) {
          return jsonResponse({ error: "Password must be at least 4 characters" }, 400);
        }
        if (state.passwordSet && !(await checkPassword(state, body.currentPassword))) {
          return jsonResponse({ error: "Current password is wrong" }, 401);
        }
        await savePassword(env, body.newPassword);
        return jsonResponse({ ok: true });
      }
      const isMutation = request.method === "POST" && pathname.startsWith("/api/") && !pathname.startsWith("/api/auth/");
      if (isMutation && state.passwordSet && !(await checkPassword(state, requestPassword(request)))) {
        return jsonResponse({ error: "Unauthorized: management password required" }, 401);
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
        return jsonResponse({ probes: publicProbes(state), events: state.events, serverNow: new Date().toISOString(), pollIntervalMs: state.pollIntervalMs });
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

      if (pathname === "/api/probes/check" && request.method === "POST") {
        const body = await readJsonBody(request);
        if (body.intervalMs !== undefined) {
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
        const { results, events, skipped } = await runDueRound(env, state, domains, force);
        if (events.length) {
          appendEvents(state, events);
          await saveEvents(env, state.events);
        }
        return jsonResponse({ results, events, skipped, probes: publicProbes(state) });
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
  // in D1 and alerted from here only, so a transition alerts once.
  async scheduled(event, env, ctx) {
    try {
      if (!env.PROBE_DB) return;
      const state = await loadState(env);
      await ensureDailyReset(env, state);
      const { events } = await runDueRound(env, state, null, false);
      if (events.length) {
        appendEvents(state, events);
        await saveEvents(env, state.events);
        await sendAlerts(env, state.alertSettings, events);
      }
    } catch (e) {
      console.error("scheduled probe failed", e);
    }
  },
};
