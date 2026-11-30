"use strict";
// Domain Probe Monitoring — standalone reimplementation.
// Zero npm dependencies. Node 18+ (global fetch, built-in http/fs).
// Probe list and background settings persist to data/*.json (gitignored).
// This is NOT an export of the hosted Muse artifact; it was rebuilt from
// the described behaviour. See README.md.

const http = require("http");
const fs = require("fs");
const path = require("path");

const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, "data");
const PROBES_FILE = path.join(DATA_DIR, "probes.json");
const BACKGROUND_FILE = path.join(DATA_DIR, "background.json");
const DAILY_COUNT_FILE = path.join(DATA_DIR, "daily-count.json");

const PRESETS = ["doc.hidns.vip", "google.com", "github.com", "cloudflare.com", "baidu.com"];
const DNS_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SRV"];
const MAX_PROBES = 20;
const DEFAULT_BACKGROUND_URL = "https://heixmi.com/wp-content/uploads/2025/06/19.jpg";
const MAX_IMAGE_BYTES = 10 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 8000;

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
probes = probes.map((p) => ({ ...newProbe(p.domain), ...p, history: Array.isArray(p.history) ? p.history.slice(-40) : [] }));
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
      // Drain/ignore body so the socket can close promptly.
      if (res.body && typeof res.body.cancel === "function") res.body.cancel().catch(() => {});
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

  // Judgement (see README): resolvable means online.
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

async function runProbeRound(domains) {
  const targets = (domains && domains.length ? domains : probes.filter((p) => !p.paused).map((p) => p.domain))
    .map((d) => probes.find((p) => p.domain === d))
    .filter(Boolean)
    .filter((p) => !p.paused);
  const events = [];
  const results = await Promise.all(targets.map(async (probe) => {
    const result = await probeDomain(probe.domain);
    const ev = applyResult(probe, result);
    if (ev) events.push(ev);
    return result;
  }));
  persistProbes();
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
      sendJson(res, 200, { probes: probes.map(publicProbe) });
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

    if (pathname === "/api/probes/check" && req.method === "POST") {
      const body = JSON.parse(await readBody(req) || "{}");
      const domains = body.domain ? [normalizeDomain(body.domain)].filter(Boolean) : null;
      const { results, events } = await runProbeRound(domains);
      sendJson(res, 200, { results, events, probes: probes.map(publicProbe) });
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

    sendJson(res, 404, { error: "Not found" });
  } catch (err) {
    sendJson(res, 500, { error: err && err.message ? err.message : String(err) });
  }
});

if (require.main === module) {
  server.listen(PORT, "0.0.0.0", () => {
    console.log("Domain Probe Monitoring listening on http://localhost:" + PORT);
  });
}

module.exports = { server, probeDomain, DNS_TYPES };
