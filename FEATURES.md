# 域名探针监控 · Domain Probe Monitoring — 功能说明 / Feature Guide

> 本文件梳理本站的全部功能点，中英双语对照：每节先中文、后英文。
> This document lists every feature of the site, bilingual: each section gives Chinese first, then English.

运行地址 / Live at: <https://est.tst.loc.cc>（另有 `https://est.cloudknow.cc.cd` 与 `https://domain-probe-monitoring.cloudknow.workers.dev`）。代码见 `cloudflare/worker.js`（Worker + D1）与 `server.js`（Node 单机版）；数据库脚本见 `cloudflare/db/`。

## 0. 一句话总览 / Overview

中文：本站对最多 20 个域名做持续、分层的可用性探测，用磨砂玻璃卡片展示状态，并在离线、延迟超标或上报节点失联时通过 Telegram 或 Webhook 发提醒；查看完全开放，所有修改需要管理密码。

English: The site continuously probes up to 20 domains with layered checks, shows their status on frosted-glass cards, and alerts via Telegram or a generic webhook on outages, latency breaches, or a silent reporter node. Viewing is fully open; every change requires the management password.

## 1. 持续探针 / Continuous Probing

中文：每个域名按固定间隔巡检一轮，默认 30 秒，可在 10 秒到 5 分钟之间调整；没有页面打开时，后台 Cron 每分钟巡检一轮，因此 30 秒以下的间隔在后台按 60 秒计。每轮结果实时写入卡片，检测次数每天按 Asia/Shanghai 午夜清零。每个域名可单独暂停、恢复、删除；工具栏有一键“立即巡检”和“全部暂停”。页面预置 google.com、github.com、cloudflare.com、baidu.com、lrt.doc.hidns.vip 五个域名。

English: Each domain is probed on a fixed interval — 30 seconds by default, adjustable from 10 seconds to 5 minutes. With no page open, a background Cron trigger runs one round per minute, so sub-minute intervals effectively run every 60 seconds in the background. Results land on the cards live, and the per-day check count resets at midnight Asia/Shanghai. Each probe can be paused, resumed, or deleted individually, and the toolbar offers “check now” and “pause all”. Five domains are preloaded: google.com, github.com, cloudflare.com, baidu.com, and lrt.doc.hidns.vip.

## 2. 分层判定 / Layered Verdicts

中文：每轮按 DNS → TCP → TLS → HTTP 四层顺序判定，第一个失败的层即短路定案，卡片上写明失败的层和原因。DNS 只认 A/AAAA/CNAME（经 DoH 查 A/AAAA，CNAME 从应答链识别）；TCP 连 443（或 80）端口；TLS 握手须通过；HTTP 只接受 200/301/302。状态分四种：在线（online）、降级（degraded，全部通过但延迟超标，或 HTTP 429）、离线（offline，某层失败）、未知（unknown，DNS 通道失败无法确认，不计入失败轮次）。Worker 上无法直接建 TCP 连接到 Cloudflare 自有 IP 时记为“TCP 未测”而非失败，TLS 在 Worker 上恒为未测。

English: Every round judges four layers in order — DNS → TCP → TLS → HTTP — and short-circuits at the first failing layer, with the failing layer and reason shown on the card. DNS considers A/AAAA/CNAME only (A/AAAA queried over DoH, CNAME read from the answer chain); TCP connects to port 443 (or 80); the TLS handshake must succeed; HTTP accepts only 200/301/302. There are four statuses: online, degraded (all layers pass but a latency band is breached, or HTTP 429), offline (a layer failed), and unknown (DNS channels failed, inconclusive — counted neither as up nor as a failure). On the Worker, TCP to Cloudflare’s own IPs cannot be measured directly and is reported as unmeasured rather than failed; TLS is always unmeasured there.

## 3. 延迟分段与阈值 / Latency Stages & Thresholds

中文：每轮记录 DNS、TCP、TLS、TTFB 四段耗时。全局延迟带（警告/严重，毫秒）为 DNS 200/800、TCP 300/900、TLS 400/1200、TTFB 1500/4000；每个域名可在卡片的“延迟阈值”面板里单独覆盖其中任意一段，留空则用全局值。连续 5 轮超限触发延迟提醒。分段耗时取最终裁决结果（权威裁决的域名取节点上报的分段数据）。

English: Each round records per-stage timings for DNS, TCP, TLS, and TTFB. The global latency bands (warning/critical, ms) are DNS 200/800, TCP 300/900, TLS 400/1200, TTFB 1500/4000. Any domain can override any stage in its card’s latency-threshold panel; blank stages keep the global bounds. Five consecutive breaching rounds trigger a latency alert. Stage timings come from the final verdict (for authority-judged domains, from the node’s reported timings).

## 4. 告警 / Alerts

中文：离线连续 3 轮发 Critical 提醒，延迟连续 5 轮发 Warning/Critical 提醒；同一域名同一级别 10 分钟内只提醒一次；恢复需连续 2 轮健康才发恢复通知。提醒走 Telegram 或通用 Webhook，在“提醒设置”面板里配置（含测试提醒按钮）；提醒凭据只存服务端，接口永不返回。最近 50 条状态变化记在事件列表里。提醒只由后台 Cron 发出，手动巡检不发提醒。

English: Three consecutive offline rounds send a Critical alert; five consecutive latency-breaching rounds send a Warning/Critical alert. Each domain and level is rate-limited to one alert per 10 minutes, and a recovery notice requires two consecutive healthy rounds. Alerts go to Telegram or a generic webhook, configured in the alert-settings panel (with a test-alert button); credentials are stored server-side only and never returned by the API. The last 50 status transitions are kept in an events list. Alerts are sent only by the background Cron handler, never by a manual check.

## 5. 历史统计 / History & Statistics

中文：每轮把结果累积到当天的聚合行（检查次数、在线次数、延迟总和/样本数、四段耗时总和/样本数），保留 35 天，每天 pruning 一次。每张卡片的“历史统计”面板有 7 天/30 天切换，显示可用率、平均延迟、检查次数，以及可用率柱状 + 延迟折线图；“分阶段延迟”视图显示四段各自的平均值和四条折线，某天某段没有数据时折线断开、不断线。未知轮次不计入统计，暂停的域名不累计。历史自本次部署日起算，没有回填。

English: Every round accumulates into a per-day aggregate row (checks, up-count, latency sum/samples, per-stage sums/counts), kept for 35 days with once-a-day pruning. Each card’s history panel toggles between 7 and 30 days and shows availability, average latency, check count, plus an availability-bar + latency-line chart; the per-stage latency view shows the four stage averages and four lines, with gaps breaking lines instead of interpolating. Unknown rounds count for neither side, and paused probes accumulate nothing. History starts from the deploy day — there is no backfill.

## 6. 多节点交叉验证 / Multi-Node Cross-Validation

中文：除 Worker 本机外，可部署上报节点（reporter）：节点用签发的一次性令牌（令牌只显示一次，服务端只存 salted SHA-256 哈希）上报自己的巡检结果，中心只保留每个节点的最新上报；超过 3 分钟未上报记为失联。卡片状态与离线裁决都由新鲜投票方共识决定：“未知”弃权，离线需要离线票过半，平局判健康（任一视角能打开即证明站点可达）；投票分裂时卡片显示“单节点异常”并在原因里写明票数与 Worker 单独判定，提醒 streak 按共识结果推进、不发误报提醒；延迟提醒始终只看 Worker 自己的测量（分裂轮次同样暂停）。工具栏“节点”面板可签发令牌、查看节点与上报 IP、删除节点；摘要区有节点数卡片，卡片上有节点状态行。

English: Besides the Worker itself, reporter nodes can be deployed: a node uploads its own round results authenticated by an issued one-time token (shown once; only a salted SHA-256 hash is stored server-side), and the center keeps only each node’s latest report. A node silent for over 3 minutes counts as stale. Card status and outage verdicts are decided by consensus of the fresh voters: “unknown” abstains, offline requires an offline majority, and ties go healthy (one vantage reaching the site proves it is up). A split vote marks the card “single-node anomaly” with the vote count and the Worker's own verdict in the reason; alert streaks follow the consensus result, so no false outage alert fires. Latency alerts always use the Worker’s own measurements (a split round pauses them too). The toolbar Nodes panel issues tokens, lists nodes with their reporting IPs, and removes nodes; a summary card shows the node count, and cards carry a node-status line.

## 7. 权威裁决路由 / Authority Routing

中文：每个域名可指定裁决方：Worker 本机，或某一个上报节点。被节点裁决的域名，其状态、可用率、历史统计和提醒 streak 全部采用该节点的新鲜上报，Worker 自己的结果只在卡片上作旁证显示；节点失联超过 staleMs（默认 180 秒）时该域名显示未知、streak 冻结，Worker 不接管。配置缺失或损坏时回退到现行判定行为。`GET/POST /api/authority` 读写映射（写操作需管理密码）；映射随配置备份一起导出/导入。回滚只需把映射改回 Worker 或删除该键，下一轮即生效，无需重新部署。

English: Each domain can designate its judging authority: the Worker itself, or one reporting node. For a node-judged domain, the status, availability, history, and alert streaks all consume that node’s fresh report, while the Worker’s own result is shown on the card as evidence only. If the node goes silent past staleMs (default 180 s), the domain shows unknown with frozen streaks, and the Worker does not take over. A missing or malformed mapping falls back to the current behavior. `GET/POST /api/authority` reads and writes the mapping (writes need the management password); it travels with config export/import. Rolling back is just switching the mapping back to the Worker or deleting the key — effective next round, no redeploy needed.

## 8. 节点失联告警 / Node-Stale Alerts

中文：上报节点超过 3 分钟未上报，后台发一条“失联”提醒；恢复上报后再发一条“恢复上报”提醒；每个失联过程各提醒一次，不重复刷屏。提醒注明该节点裁决的域名（失联期间这些域名按未知处理）。从未上报过的节点不监视；删除的节点静默移出监视，不发恢复提醒。监视状态记在 `node-stale-alerts` 行；`GET /api/nodes` 对每个节点暴露 `staleAlerted`。

English: A reporter node silent for over 3 minutes triggers one “node lost” alert, and one “node recovered” alert when it reports again — one of each per episode, never repeated every minute. The alert names the domains the node judges (they fall back to unknown while it is silent). Nodes that never reported are not watched; a removed node drops out of the watch set silently, with no recovery notice. Watch state lives in the `node-stale-alerts` row, and `GET /api/nodes` exposes `staleAlerted` per node.

## 9. 维护窗口 / Maintenance Windows

中文：每个域名可开一个维护窗口（1–1440 分钟，0 或 null 清除），窗口内不发送该域名的任何提醒（离线、延迟、恢复都不发），但巡检、历史统计、计数和 streak 照常进行，因此窗口结束时仍离线会在下一轮正常提醒。窗口过期自动失效，也可提前结束。窗口内的卡片和只读状态页显示“维护中”标记。维护窗口是运行时状态，不进入配置备份。

English: Each domain can open a maintenance window (1–1440 minutes; 0 or null clears it). While it runs, no alert of any kind is sent for that domain — outage, latency, or recovery — but probing, history, counts, and streaks keep running, so a domain still down when the window ends alerts on the next pass. Expired windows go inert automatically and can also be ended early. Cards and the read-only status page show an “in maintenance” badge while a window runs. Maintenance windows are runtime state and are excluded from config backups.

## 10. 管理密码与安全 / Management Password & Security

中文：查看（GET）完全开放，所有修改（POST）都需要管理密码；密码只存 salted SHA-256 哈希，永不明文存储；每个浏览器标签页输入一次（sessionStorage），可在页面内凭当前密码修改。同一 IP 在 15 分钟内猜错 5 次即锁定该 IP 的全部密码校验 15 分钟（429 + `Retry-After`），猜中一次即清零。`POST /api/admin/kv` 是密码保护的维护端点，可读写单个 D1 行（值 ≤ 1,000,000 字符，密码行拒绝写入），供批量维护走 Worker 绑定高速写入。

English: Reads (GET) are fully open; every change (POST) requires the management password. The password is stored only as a salted SHA-256 hash, never in plaintext; it is entered once per browser tab (sessionStorage) and can be changed from the page with the current password. Five failed guesses from one IP within 15 minutes lock that IP out of all password checks for 15 minutes (429 + `Retry-After`); one success clears the record. `POST /api/admin/kv` is a password-gated maintenance endpoint for reading/writing single D1 rows (value ≤ 1,000,000 characters; password rows are rejected as keys), so bulk maintenance goes through the Worker’s binding at full speed.

## 11. 配置备份 / Configuration Backup

中文：工具栏“备份配置”可导出 JSON（version 1）：探针域名 + 暂停状态 + 延迟阈值、提醒设置（含密钥）、巡检间隔、背景、事件、countDate、权威映射；导出需管理密码，且永不包含密码哈希、默认背景数据块和节点令牌。导入时严格校验（版本号、至少一个合法域名、提醒设置可用、背景 ≤ 10MB、探针 ≤ 20 个），导入后实时计数器重新开始。Node 单机版镜像了导入/导出接口（无密码校验、不含提醒设置）。

English: The toolbar “backup config” button exports JSON (version 1): probe domains + paused state + latency bands, alert settings (including secrets), poll interval, background, events, countDate, and the authority mapping. Export requires the management password and never includes the password hash, default-background chunks, or node tokens. Import validates strictly (version, at least one valid domain, usable alert settings, background ≤ 10 MB, probes ≤ 20), and live counters restart fresh after a restore. The standalone Node build mirrors the import/export endpoints (no password check, no alert settings).

## 12. 界面与个性化 / Interface & Personalization

中文：磨砂玻璃卡片，四张摘要卡（服务器总数、在线服务器、离线服务器、节点；降级计入在线数）。卡片按状态分组显示（在线 → 降级 → 未知 → 离线），组内可拖拽排序或用 ↑/↓ 按钮移动，顺序存服务端（需密码）。字号 6–20 可调（默认 12），中英切换，状态栏有下一轮倒计时和上轮时间。自定义背景支持上传 JPG/PNG（≤ 10MB）或图片 URL，亮度滑杆 60%–200%；默认背景图自托管于 D1（base64 分块 + 清单行，损坏时回退外链）。按钮有划过变色发光效果，点击时从点击处扩散红色涟漪；`prefers-reduced-motion` 时动效关闭。

English: Frosted-glass cards with four summary cards (total servers, online servers, offline servers, nodes; degraded counts as online). Cards are grouped by status (online → degraded → unknown → offline) and can be reordered by drag-and-drop or ↑/↓ buttons within their group, with the order persisted server-side (password-gated). Font size is adjustable from 6 to 20 (default 12), the language toggles between Chinese and English, and the status bar shows the next-round countdown and last-round time. Custom backgrounds accept a JPG/PNG upload (≤ 10 MB) or an image URL, with a brightness slider from 60% to 200%; the default background is self-hosted in D1 (base64 chunks + manifest row, falling back to the external URL if damaged). Buttons glow and change color on hover and emit a red ripple from the click point; animations are disabled under `prefers-reduced-motion`.

## 13. 只读状态页与徽章 / Read-Only Status Page & Badge

中文：`GET /status` 是可分享的只读状态页：无密码界面、无任何修改控件，只拉取探针和背景数据，30 秒自动刷新，支持 `?lang=en` 和 `?domain=` 过滤，`noindex`。`GET /badge.svg`（别名 `/api/badge.svg`）返回 shields 风格的 SVG 徽章（整体状态，`?domain=` 看单个域名，`?label=` 改左侧文字，缓存 60 秒）。主页面有“分享状态页”面板，提供状态页链接、徽章预览和 Markdown/HTML 引用片段。

English: `GET /status` is a shareable read-only status page: no password UI, no mutation controls, fetching only probe and background data, auto-refreshing every 30 seconds, with `?lang=en` and `?domain=` filters, and `noindex`. `GET /badge.svg` (alias `/api/badge.svg`) returns a shields-style SVG badge (overall state, `?domain=` for one probe, `?label=` to override the left text, cached 60 seconds). The main page has a share panel with the status-page link, a badge preview, and copyable Markdown/HTML snippets.

## 14. 存储、部署与运行模式 / Storage, Deployment & Runtime Modes

中文：Worker 版状态全部存在 Cloudflare D1 数据库 `domain-probe-monitoring` 的单表 `kv_store (key TEXT PRIMARY KEY, value TEXT NOT NULL)` 中，一行一个状态键，键的完整清单见 `cloudflare/db/schema.sql`；Cron Trigger `*/1 * * * *` 驱动后台巡检。自定义域名 `est.tst.loc.cc`（另有 `est.cloudknow.cc.cd`）与 workers.dev 地址同时在线。Node 单机版（`server.js`，零依赖）把状态存为 `data/` 下的 JSON 文件，可直接跑，也可用 `REPORT_MODE=1` + `REPORT_URL` + `NODE_ID` + `NODE_TOKEN` + `REPORT_INTERVAL_MS`（默认 60 秒，最小 10 秒）作上报节点，配 systemd 可长期托管。

English: The Worker build persists all state in the Cloudflare D1 database `domain-probe-monitoring`, in the single table `kv_store (key TEXT PRIMARY KEY, value TEXT NOT NULL)` — one row per state key; the full key inventory is documented in `cloudflare/db/schema.sql`. A Cron Trigger (`*/1 * * * *`) drives background rounds. The custom domains `est.tst.loc.cc` (plus `est.cloudknow.cc.cd`) and the workers.dev URL are all live. The standalone Node build (`server.js`, zero dependencies) stores state as JSON files under `data/`; it can run directly, or act as a reporter node with `REPORT_MODE=1` plus `REPORT_URL`, `NODE_ID`, `NODE_TOKEN`, and `REPORT_INTERVAL_MS` (default 60 s, minimum 10 s), hosted long-term under systemd.

## 15. HTTP API 一览 / HTTP API Reference

说明：除特别注明外，`POST` 需管理密码（`x-probe-password` 请求头）；`GET` 开放。Unless noted, `POST` requires the management password (`x-probe-password` header); `GET` is open.

| 方法 Method | 路径 Path | 说明 / Description |
|---|---|---|
| GET | `/api/probes` | 探针列表与状态 / Probe list and status |
| POST | `/api/probes/check` | 触发巡检（可带 `force`/`domain`，仅 `{intervalMs}` 时改间隔） / Trigger a round (`force`/`domain`; a bare `{intervalMs}` changes the interval) |
| POST | `/api/probes/pause` | 暂停/恢复单个域名 / Pause/resume one domain |
| POST | `/api/probes/pause-all` | 全部暂停/恢复 / Pause/resume all |
| POST | `/api/probes/remove` | 删除域名 / Remove a domain |
| POST | `/api/probes/order` | 保存组内卡片顺序 / Save in-group card order |
| POST | `/api/probes/bands` | 设置/清除每域名延迟阈值 / Set/clear per-domain latency bands |
| POST | `/api/probes/maintenance` | 设置/清除维护窗口（分钟 1–1440，0/null 清除） / Set/clear a maintenance window (minutes 1–1440, 0/null clears) |
| GET | `/api/stats?domain=&days=7\|30` | 历史统计（可用率 + 分段延迟） / History stats (availability + stage latency) |
| GET | `/api/background` | 当前背景（含自托管默认图） / Current background (incl. self-hosted default) |
| POST | `/api/background` | 设置自定义背景（上传/URL） / Set a custom background (upload/URL) |
| POST | `/api/background/reset` | 恢复默认背景 / Restore the default background |
| GET/POST | `/api/alerts` | 提醒设置读取/保存 / Read/save alert settings |
| POST | `/api/alerts/test` | 发送测试提醒 / Send a test alert |
| GET | `/api/nodes` | 节点上报列表（含 `stale`/`staleAlerted`） / Node reports (with `stale`/`staleAlerted`) |
| POST | `/api/nodes/token` | 签发节点令牌（令牌只显示一次） / Issue a node token (shown once) |
| POST | `/api/nodes/remove` | 删除节点令牌与上报 / Remove a node’s tokens and report |
| POST | `/api/nodes/report` | 节点上报（令牌认证，不走管理密码） / Node report (token auth, no management password) |
| GET/POST | `/api/authority` | 权威映射读取/保存 / Read/save the authority mapping |
| GET | `/api/config/export` | 导出配置 JSON（需密码） / Export config JSON (password required) |
| POST | `/api/config/import` | 导入配置 JSON（需密码） / Import config JSON (password required) |
| POST | `/api/admin/kv` | 维护端点：读写单个 D1 行 / Maintenance endpoint: read/write one D1 row |
| POST | `/api/auth/login` | 密码校验（登录） / Verify the password (login) |
| POST | `/api/auth/password` | 修改管理密码 / Change the management password |
| GET | `/api/auth/status` | 是否已设密码（不泄露密码本身） / Whether a password is set (reveals nothing else) |
| GET | `/status` | 只读状态页 / Read-only status page |
| GET | `/badge.svg`, `/api/badge.svg` | 状态徽章 SVG / Status badge SVG |

## 16. 限制与边界 / Limits & Boundaries

中文：域名上限 20 个；活跃域名超过 8 个时自动分轮巡检（每轮查一组、轮流推进，状态栏显示下一组），以免单轮超出 Workers 免费版 50 个子请求额度；巡检间隔 10 秒–5 分钟（后台 Cron 下限 60 秒）；背景图 ≤ 10MB、亮度 60%–200%；事件保留 50 条、单卡历史 40 条、日统计保留 35 天；维护窗口最长 24 小时；延迟阈值须满足 0 < 警告 < 严重；D1 免费额度为每天 10 万行写入 / 500 万行读取（UTC 午夜重置）。权威裁决、节点投票与失联告警的判定口径见第 6–8 节；页面 HTML 本身 `no-store`，新部署后硬刷新即可看到。

English: At most 20 domains; with more than 8 active domains rounds split automatically (one group per round in rotation, shown in the status bar) so a round stays within the Workers free-plan 50-subrequest budget; poll interval 10 s–5 min (60 s floor under the background Cron); background image ≤ 10 MB, brightness 60%–200%; events capped at 50, per-card history at 40 entries, daily stats kept 35 days; maintenance windows last at most 24 hours; latency bands require 0 < warning < critical. The D1 free quota is 100,000 rows written and 5,000,000 rows read per day (reset at 00:00 UTC). The decision rules for authority routing, node voting, and stale alerts are in sections 6–8; the page HTML itself is served `no-store`, so a hard refresh shows a fresh deploy.
