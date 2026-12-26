# Domain Probe Monitoring

Domain Probe Monitoring monitors up to 20 domains server-side. It judges each domain in four layers — DNS (A/AAAA via DoH, CNAME read from the answer chain), TCP connect to port 443 (or 80), TLS handshake, HTTP status (only 200/301/302 pass; a 429 rate limit degrades instead of failing) — short-circuiting at the first failed stage, which the card names. Cards show status, availability, latency, and history. Backgrounds and responsive layouts are supported.

## 部署服务

想在自己的 Cloudflare 账号上跑一套？提供部署服务：基础版 ¥150（Worker + D1 + 域名绑定 + 告警调通），标准版 ¥350（加自有节点与多节点共识），年度代维 ¥800/年。演示站：<https://est.tst.loc.cc>。详情、流程与安全规则见 [SERVICE.md](SERVICE.md)（价格为建议价）。

## Run

```sh
node server.js
```

Open http://localhost:3000 (set `PORT` to use another port). Requires Node.js 18 or later. No npm dependencies and no build step: `server.js` serves the single `index.html` frontend and the JSON API.

## Features

- Preset probes: doc.hidns.vip, google.com, github.com, cloudflare.com, baidu.com. Add single or batch domains (comma/newline separated), up to 20 probes.
- Per-probe pause, resume, delete, and immediate check, plus pause-all and check-now-all. The probe list persists server-side in `data/probes.json` (gitignored).
- Polling every 30 seconds by default, adjustable from 10 seconds to 5 minutes. One scheduler serves every trigger: a non-forced round runs only when the interval has elapsed since the last full round (measured from that round's start, so slow probing never stalls the countdown at 0), and an atomic claim lets only one trigger run it, so page ticks and the Cron can neither double-count nor lose a round. The page triggers every 2 seconds and the server due-gate decides, so the countdown (the server's published next-round time) stays accurate; single-probe checks never reset the full-round clock, and the stored interval is written only when the user changes the select. With no page open, only the 1-minute Cron triggers, so sub-minute intervals floor at 60 seconds in the background (Cron Triggers cannot fire more often).
- Per-card availability, recent/average latency, check count, last check time, resolved IP, consecutive failures, last-40 history bars, per-channel details, and a status-change event stream.
- Layout: three stat cards, a status bar with a next-round countdown and last-round time, a toolbar with check-all, pause-all, poll interval, custom background, an inline background-brightness slider and the language toggle, a full-width add-domain row, and two-column probe cards grouped by status (online first, offline last; drag cards to reorder within a status group, order is saved server-side) with a status dot, this-round latency, a per-stage timings line (DNS/TCP/TLS/TTFB) naming the failed stage, resolved-IP/TTL line, DNS method capsules, history bars, and availability/average/check-count line.
- Language switching: Chinese (default) / English toggle in the page header, saved in the browser (localStorage). All labels, buttons, status names, and probe result reasons switch; the backend reason strings stay in English in the API/channel details.
- Custom background: upload JPG/PNG (max 10 MB) or set one from an http/https image URL (JPG/PNG/WebP, max 10 MB, fetched and validated server-side). Brightness slider 60%–200% (default 100%), restore-default button, overlay popup panel. Responsive on desktop, phone, tablet, and iPad.
- Background probing and alerts (Cloudflare Worker only): a Cron Trigger runs a probe round every minute even when the page is closed, stores status-change events in the D1 database, and alerts via Telegram or a generic webhook, configured from the alert-settings popup (toolbar button, right after the management-password button; credentials stored server-side only, never returned by the API). Alerts are debounced: 3 consecutive failed rounds trigger a Critical outage alert (10-minute cooldown per level, so a Warning → Critical escalation notifies at once), 3 consecutive rounds over a latency band trigger a Warning/Critical latency alert, and 2 consecutive healthy rounds after an alert send a recovery notice. A single failed round only flips the displayed status.
- Management password (Cloudflare Worker only): viewing stays open for anyone with the link; every change (add, delete, pause, background, alert settings) requires the management password. The password is stored as a salted SHA-256 hash in the D1 database, entered once per browser tab, and changeable from the page; when no password is set yet the page shows a one-time setup form.
- Public status page and badge (Cloudflare Worker only): `/status` is a read-only page with no admin controls, safe to share with anyone (`?lang=en` for English, `?domain=` to show one probe); `/badge.svg` is a small shields-style SVG badge for READMEs and dashboards (`?domain=` for one probe, `?label=` for a custom label, also at `/api/badge.svg`). The main page's share button shows both links with copyable Markdown/HTML snippets.

## Judgement rule

Each domain is judged in four layers, short-circuiting at the first failure, and the card names the failed stage:

1. **DNS**: record types A, AAAA, and CNAME are queried in parallel via DNS-over-HTTPS (Google, with Cloudflare as fallback). No answer in any of the three (NXDOMAIN, SERVFAIL, or no record) means offline at the DNS stage — a domain with only NS records fails here. If the DNS channels themselves fail, the probe is unknown (cannot confirm).
2. **TCP**: a socket connects to a resolved IP on port 443 (falling back to 80). Refused or timed out means offline at the TCP stage.
3. **TLS**: a TLS handshake on the open connection, verifying the certificate (expiry and SAN match; the Node version also attaches a CERT_EXPIRING tag when 30 or fewer days remain). A failed handshake, an expired certificate, or a SAN mismatch means offline at the TLS stage. The Worker runtime exposes no peer certificate, so there the TLS stage is proven by a successful HTTPS fetch after a proven TCP connect, and no certificate-expiry tag is available.
4. **HTTP**: a GET request must complete with status 200 or an explicit 301/302; anything else (5xx, 403/404, timeout) means offline at the HTTP stage. A 429 (rate limited) is the exception: the server answered and is throttling this vantage point, so it degrades the probe instead of failing it.

Latency over a stage's band (DNS 100/500ms, TCP 150/600ms, TLS 200/800ms, TTFB 400/1200ms) never marks a probe offline on its own: it degrades the status, and after 3 consecutive breaching rounds it alerts. Unknown means the probe could not be confirmed. Multi-node consensus (phase 2) gates outage alerts: with fresh node reports, an outage must win a majority vote over this Worker plus every reporting node ("unknown" abstains); a split vote marks the card 单节点异常， pauses the alert streaks, and fires no outage alert; a node silent for over 3 minutes stops voting and the Worker decides alone. Latency alerts stay Worker-only measurements.

## Reporter node (multi-node)

A second machine can probe the same list from its own network and upload its results to the central page (the Cloudflare Worker deployment). The probe list stays managed on the central page; the reporter re-syncs it before every round.

1. On the central page, unlock with the management password, open the toolbar **Nodes** panel, and issue a token for the node ID you will run (e.g. `frankfurt`). The token is shown once — copy it. Each report's source IP is recorded server-side (CF-Connecting-IP); the summary row shows a Nodes card with the node count, names, and IPs.
2. On the node machine, from this repository root:

```sh
REPORT_MODE=1 REPORT_URL=https://est.tst.loc.cc NODE_ID=frankfurt NODE_TOKEN=<token> node server.js
```

It probes once a minute (`REPORT_INTERVAL_MS` overrides the interval, minimum 10 seconds) and logs each upload. A systemd unit keeps it running:

```ini
[Unit]
Description=Domain probe reporter
After=network-online.target
Wants=network-online.target

[Service]
User=ubuntu
WorkingDirectory=/path/to/domain-probe-monitoring
Environment=REPORT_MODE=1
Environment=REPORT_URL=https://est.tst.loc.cc
Environment=NODE_ID=frankfurt
EnvironmentFile=/path/to/reporter.env
ExecStart=/usr/bin/node server.js
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
```

with `reporter.env` containing only `NODE_TOKEN=<token>` (mode `600`). The reporter authenticates with the node token (`x-node-token` header) to `POST /api/nodes/report`; the token is bound to its node ID and is stored on the Worker only as a salted SHA-256 hash. Nodes that stop reporting for over 3 minutes show as unreachable on the page; removing a node (token + last report) is done from the Nodes panel.

## Note

This is a standalone reimplementation, not an export of the hosted Muse artifact. The default background is stored in the Worker's D1 database (self-hosted, chunked rows), with the remote URL https://heixmi.com/wp-content/uploads/2025/06/19.jpg only as a last-resort fallback; no image file is included in this repository.
