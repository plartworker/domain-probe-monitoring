# Domain Probe Monitoring — Cloudflare Workers

Domain Probe Monitoring monitors up to 20 domains server-side. It checks DNS (A, AAAA, CNAME, MX, NS, TXT, SRV) via DoH plus HTTPS/HTTP; any DNS hit means online, with the resolution method labeled. Cards show status, availability, latency, and history. Backgrounds and responsive layouts are supported.

This directory is the Cloudflare Workers deployment of the project. The Node.js version in the repository root (`server.js` + `index.html`) is unchanged; this Worker (`worker.js`) implements the same `/api/*` endpoints and the same probe judgement, with persistence in Cloudflare KV instead of the Node version's `data/*.json` files. The frontend in `public/index.html` is a copy of the root `index.html` and calls the same relative `/api/*` routes.

Background probing and alerts (Worker only): a Cron Trigger (`[triggers]` in `wrangler.toml`, `*/1 * * * *`) runs a probe round every minute even when the page is closed, stores status-change events in KV (`events` key), and alerts on outage/recovery via Telegram or a generic webhook, configured from the alert-settings section on the page (`/api/alerts`; credentials stored in KV only, the API never returns them).

Management password (Worker only): viewing (GET) stays open; every change (POST) requires the management password, sent as the `x-probe-password` header. The password is stored as a salted SHA-256 hash in a single KV value (`admin-password`), set or changed from the page (`/api/auth/password`; a change needs the current password, the first set does not). When no password is set yet, the page shows a one-time setup form.

Probe rounds persist at most once every 5 minutes unless a probe's status changed, to stay within the free KV plan's 1,000 writes/day; user actions (add, remove, pause) always persist immediately.

## Deploy with Wrangler (CLI)

Run these commands from this `cloudflare/` directory.

### (a) Log in

```sh
wrangler login
```

### (b) Create the KV namespace

```sh
wrangler kv namespace create PROBE_KV
```

The `wrangler.toml` in this directory already contains the KV namespace id for the live deployment; if you recreate the namespace, copy the new `id` from the command output into the `kv_namespaces` entry. Keep the binding name `PROBE_KV`: `worker.js` reads and writes the `probes` and `background` keys through that binding, seeding the 5 preset probes when KV is empty.

### (c) Deploy

```sh
wrangler deploy
```

### (d) Open the site

Open the `*.workers.dev` URL printed by `wrangler deploy` (for example, `https://domain-probe-monitoring.<your-subdomain>.workers.dev`).

## Deploy from the Cloudflare dashboard (GitHub)

1. In the Cloudflare dashboard, go to Workers & Pages, then Create, and connect the GitHub repository `plartworker/domain-probe-monitoring`.
2. Set the root directory to `cloudflare`.
3. Add a KV namespace binding named `PROBE_KV`, bound to a KV namespace you create in Workers & Pages > KV (or let the dashboard create one). The binding name must be exactly `PROBE_KV`.
4. Deploy. The dashboard uses `wrangler.toml` in the root directory for the Worker name and the Static Assets configuration serving `public/`.

## Notes

- KV replaces the Node `data/*.json` files: probe list and background settings are stored under the `probes` and `background` keys. Probe history and background settings do not migrate automatically from a Node deployment; a fresh Workers deployment starts with the 5 preset probes.
- The Node version in the repository root is unchanged by this directory.
- The default background still loads from the remote URL `https://heixmi.com/wp-content/uploads/2025/06/19.jpg`, with a dark gradient fallback; no binary files are included in this repository.
- Layout: three stat cards, a status bar with a next-round countdown and last-round time, a toolbar with check-all, pause-all, poll interval, custom background, an inline background-brightness slider and the language toggle, a full-width add-domain row, and two-column probe cards with a status dot, this-round latency, resolvable-methods line, resolved-IP/TTL line, method capsules, history bars, and availability/average/check-count line.
- Language switching: Chinese (default) / English toggle in the page header, saved in the browser (localStorage).
- Custom backgrounds (upload JPG/PNG up to 10 MB, or an http/https image URL in JPG/PNG/WebP up to 10 MB, fetched and validated server-side by magic bytes) and brightness (60%–200%, default 100%) are stored in KV as data URLs, so large custom backgrounds count against KV value size limits. Keep custom background images small where possible.
- Polling runs while the page is open. The default polling interval is 30 seconds, adjustable from 10 seconds to 5 minutes. The layout is responsive on desktop, phone, tablet, and iPad.
