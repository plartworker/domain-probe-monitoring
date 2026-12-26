# Domain Probe Monitoring — Cloudflare Workers

Domain Probe Monitoring monitors up to 20 domains server-side. It judges each domain in four layers — DNS (A/AAAA via DoH, CNAME read from the answer chain), TCP connect to port 443 (or 80), TLS handshake, HTTP status (only 200/301/302 pass; a 429 rate limit degrades instead of failing) — short-circuiting at the first failed stage, which the card names. Cards show status, availability, latency, and history. Backgrounds and responsive layouts are supported.

This directory is the Cloudflare Workers deployment of the project. The Node.js version in the repository root (`server.js` + `index.html`) is unchanged; this Worker (`worker.js`) implements the same `/api/*` endpoints and the same probe judgement, with persistence in a Cloudflare D1 database instead of the Node version's `data/*.json` files. The frontend in `public/index.html` is a copy of the root `index.html` and calls the same relative `/api/*` routes.

Storage: one D1 database (`domain-probe-monitoring`), one table `kv_store (key TEXT PRIMARY KEY, value TEXT)`, one row per state key (`probes`, `background`, `count-date`, `events`, `alert-settings`, `admin-password`). The D1 free plan allows 100,000 rows written/day (vs KV's 1,000 writes/day, which the every-minute cron plus page polling exhausted on 2026-12-01), so every probe round persists immediately. The state was migrated from the old KV namespace on 2026-12-01 with no data loss; the KV namespace is no longer used.

Background probing and alerts (Worker only): a Cron Trigger (`[triggers]` in `wrangler.toml`, `*/1 * * * *`) runs a probe round every minute even when the page is closed, stores status-change events in D1 (`events` row), and alerts via Telegram or a generic webhook, configured from the alert-settings popup (toolbar button, right after the management-password button; `/api/alerts`; credentials stored in D1 only, the API never returns them). Alerts are debounced: 3 consecutive failed rounds trigger a Critical outage alert (10-minute cooldown per level), 3 consecutive rounds over a latency band trigger a Warning/Critical latency alert, and 2 consecutive healthy rounds after an alert send a recovery notice. One scheduler serves every trigger: a non-forced round runs only when the interval has elapsed since the last full round (a dedicated `last-full-round-at` row; single-probe checks never move it), and an atomic claim on a `round-claim` row lets only one trigger run it. The page triggers every 2 seconds and the server due-gate decides, so the countdown stays accurate; with no page open the Cron is the only trigger, so sub-minute intervals floor at 60 seconds in the background.

Management password (Worker only): viewing (GET) stays open; every change (POST) requires the management password, sent as the `x-probe-password` header. The password is stored as a salted SHA-256 hash in a single D1 row (`admin-password`), set or changed from the page (`/api/auth/password`; a change needs the current password, the first set does not). When no password is set yet, the page shows a one-time setup form.

Maintenance writes (Worker only): `POST /api/admin/kv` with `{ key, value }` upserts one D1 row, or deletes it when `value` is `null`; it needs the management password like every other POST, and the password rows are rejected as keys. It exists because writing D1 from outside through the Cloudflare API channel takes minutes per call, while the Worker writes through its binding in milliseconds — bulk maintenance such as seeding the self-hosted default background in chunks goes through here over plain HTTPS (see `seed_via_endpoint.py` in the maintainer's seed-assets, not in this repo).

Public status page and badge (Worker only): `GET /status` serves a read-only page with no password UI and no mutation controls (`?lang=en` for English, `?domain=` to show one probe), and `GET /badge.svg` (alias `/api/badge.svg`) serves a shields-style SVG badge showing the overall state, or one probe's state with `?domain=` (`?label=` overrides the badge's left-hand text). The main page's share panel shows the status-page link and copyable Markdown/HTML badge snippets.

Multi-node reporting (Worker only): reporter nodes upload their own round results to `POST /api/nodes/report`, authenticated by a node token (`x-node-token` header) issued from the page's Nodes panel (management password required; the token is bound to its node ID and stored only as a salted SHA-256 hash in the `node-tokens` row). Only the latest report per node is kept (`node-report:<nodeId>`); `GET /api/nodes` returns all reports with a `stale` flag after 3 minutes without a report. The Node version runs as a reporter with `REPORT_MODE=1` (see the root README). Consensus (phase 2): outage alerts require a majority-offline vote over the Worker plus all fresh node reports ("unknown" abstains); a split vote sets the probe's `divergent` flag (shown on the card as 单节点异常） and pauses the alert streaks; stale nodes don't vote. Each probe's public JSON exposes `divergent`, `consensusVoters`, and `consensusOffline`.

## Deploy with Wrangler (CLI)

Run these commands from this `cloudflare/` directory.

### (a) Log in

```sh
wrangler login
```

### (b) Create the D1 database

```sh
wrangler d1 create domain-probe-monitoring
wrangler d1 execute domain-probe-monitoring --command "CREATE TABLE IF NOT EXISTS kv_store (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
```

The `wrangler.toml` in this directory already contains the D1 database id for the live deployment; if you recreate the database, copy the new `database_id` from the command output into the `d1_databases` entry. Keep the binding name `PROBE_DB`: `worker.js` reads and writes the `kv_store` table through that binding, seeding the 5 preset probes when the table is empty.

### (c) Deploy

```sh
wrangler deploy
```

### (d) Open the site

Open the `*.workers.dev` URL printed by `wrangler deploy` (for example, `https://domain-probe-monitoring.<your-subdomain>.workers.dev`).

## Deploy from the Cloudflare dashboard (GitHub)

1. In the Cloudflare dashboard, go to Workers & Pages, then Create, and connect the GitHub repository `plartworker/domain-probe-monitoring`.
2. Set the root directory to `cloudflare`.
3. Add a D1 database binding named `PROBE_DB`, bound to a D1 database you create in Workers & Pages > D1 (or let the dashboard create one), then run `CREATE TABLE IF NOT EXISTS kv_store (key TEXT PRIMARY KEY, value TEXT NOT NULL)` against it. The binding name must be exactly `PROBE_DB`.
4. Deploy. The dashboard uses `wrangler.toml` in the root directory for the Worker name and the Static Assets configuration serving `public/`.

## Notes

- D1 replaces the Node `data/*.json` files: probe list, background settings, events, alert settings and the password hash are stored as rows in the `kv_store` table. Probe history and background settings do not migrate automatically from a Node deployment; a fresh Workers deployment starts with the 5 preset probes.
- The Node version in the repository root is unchanged by this directory.
- The default background still loads from the remote URL `https://heixmi.com/wp-content/uploads/2025/06/19.jpg`, with a dark gradient fallback; no binary files are included in this repository.
- Layout: three stat cards, a status bar with a next-round countdown and last-round time, a toolbar with check-all, pause-all, poll interval, custom background, an inline background-brightness slider and the language toggle, a full-width add-domain row, and two-column probe cards grouped by status (online first, offline last; drag cards to reorder within a status group, order is saved server-side) with a status dot, this-round latency, a per-stage timings line (DNS/TCP/TLS/TTFB) naming the failed stage, resolved-IP/TTL line, DNS method capsules, history bars, and availability/average/check-count line.
- Judgement rule: layered DNS -> TCP -> TLS -> HTTP with short-circuiting (see the root README). Worker limits: TCP uses the `cloudflare:sockets` connect API against the resolved IP; the TLS stage is proven by a successful HTTPS fetch after a proven TCP connect, because the Worker runtime exposes no peer certificate — so no certificate-expiry tag is available here (the Node version inspects the real certificate and attaches CERT_EXPIRING within 30 days).
- Language switching: Chinese (default) / English toggle in the page header, saved in the browser (localStorage).
- Custom backgrounds (upload JPG/PNG up to 10 MB, or an http/https image URL in JPG/PNG/WebP up to 10 MB, fetched and validated server-side by magic bytes) and brightness (60%–200%, default 100%) are stored in D1 as data URLs, so large custom backgrounds count against the 2 MB per-row limit. Keep custom background images small where possible.
- Polling runs while the page is open. The default polling interval is 30 seconds, adjustable from 10 seconds to 5 minutes. The layout is responsive on desktop, phone, tablet, and iPad.
