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
