# Domain Probe Monitoring

Domain Probe Monitoring monitors up to 20 domains server-side. It checks DNS (A, AAAA, CNAME, MX, NS, TXT, SRV) via DoH plus HTTPS/HTTP; any DNS hit means online, with the resolution method labeled. Cards show status, availability, latency, and history. Backgrounds and responsive layouts are supported.

## Run

```sh
node server.js
```

Open http://localhost:3000 (set `PORT` to use another port). Requires Node.js 18 or later. No npm dependencies and no build step: `server.js` serves the single `index.html` frontend and the JSON API.

## Features

- Preset probes: doc.hidns.vip, google.com, github.com, cloudflare.com, baidu.com. Add single or batch domains (comma/newline separated), up to 20 probes.
- Per-probe pause, resume, delete, and immediate check, plus pause-all and check-now-all. The probe list persists server-side in `data/probes.json` (gitignored).
- Polling every 30 seconds by default, adjustable from 10 seconds to 5 minutes.
- Per-card availability, recent/average latency, check count, last check time, resolved IP, consecutive failures, last-40 history bars, per-channel details, and a status-change event stream.
- Layout: three stat cards, a status bar with a next-round countdown and last-round time, a toolbar with check-all, pause-all, poll interval, custom background, an inline background-brightness slider and the language toggle, a full-width add-domain row, and two-column probe cards with a status dot, this-round latency, resolvable-methods line, resolved-IP/TTL line, method capsules, history bars, and availability/average/check-count line.
- Language switching: Chinese (default) / English toggle in the page header, saved in the browser (localStorage). All labels, buttons, status names, and probe result reasons switch; the backend reason strings stay in English in the API/channel details.
- Custom background: upload JPG/PNG (max 10 MB) or set one from an http/https image URL (JPG/PNG/WebP, max 10 MB, fetched and validated server-side). Brightness slider 60%–200% (default 100%), restore-default button, overlay popup panel. Responsive on desktop, phone, tablet, and iPad.
- Background probing and alerts (Cloudflare Worker only): a Cron Trigger runs a probe round every minute even when the page is closed, stores status-change events in the D1 database, and alerts on outage/recovery via Telegram or a generic webhook, configured from the alert-settings popup (toolbar button, right after the management-password button; credentials stored server-side only, never returned by the API).
- Management password (Cloudflare Worker only): viewing stays open for anyone with the link; every change (add, delete, pause, background, alert settings) requires the management password. The password is stored as a salted SHA-256 hash in the D1 database, entered once per browser tab, and changeable from the page; when no password is set yet the page shows a one-time setup form.
- Public status page and badge (Cloudflare Worker only): `/status` is a read-only page with no admin controls, safe to share with anyone (`?lang=en` for English, `?domain=` to show one probe); `/badge.svg` is a small shields-style SVG badge for READMEs and dashboards (`?domain=` for one probe, `?label=` for a custom label, also at `/api/badge.svg`). The main page's share button shows both links with copyable Markdown/HTML snippets.

## Judgement rule

For each domain, DNS record types A, AAAA, CNAME, MX, NS, TXT, and SRV are queried in parallel via DNS-over-HTTPS (Google, with Cloudflare as fallback), and HTTPS is checked directly, falling back to HTTP. Any DNS hit in any of the seven types means online, and the card names the resolution method(s) and resolved address/target. NXDOMAIN, or no record in all seven types, means offline. If the DNS channels themselves fail, HTTPS/HTTP reachability is used as the fallback. Degraded means the domain resolved by DNS but at least one DNS channel failed. Unknown means the probe could not be confirmed. HTTP(S) reachability is shown in the channel details and does not overturn an online verdict under the resolvable-means-online rule.

## Note

This is a standalone reimplementation, not an export of the hosted Muse artifact. The default background is stored in the Worker's D1 database (self-hosted, chunked rows), with the remote URL https://heixmi.com/wp-content/uploads/2025/06/19.jpg only as a last-resort fallback; no image file is included in this repository.
