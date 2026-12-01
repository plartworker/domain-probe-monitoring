-- ============================================================================
-- Domain Probe Monitoring — read-only inspection queries
-- 域名探针监控 — 只读巡检查询
--
-- Run with / 执行方式：
--   wrangler d1 execute domain-probe-monitoring --remote --file cloudflare/db/queries.sql
-- These are all SELECTs: they change nothing.
-- 以下全部为 SELECT，不修改任何数据。
-- ============================================================================

-- Total rows and total stored size / 总行数与总存储大小
SELECT COUNT(*) AS rows, COALESCE(SUM(LENGTH(value)), 0) AS total_value_chars FROM kv_store;

-- Rows grouped by key prefix / 按键前缀分组统计
SELECT
  CASE
    WHEN key LIKE 'daily:%' THEN 'daily:<domain>:<date>'
    WHEN key LIKE 'node-report:%' THEN 'node-report:<nodeId>'
    WHEN key LIKE 'auth-fail:%' THEN 'auth-fail:<ip>'
    WHEN key LIKE 'default-bg-%' THEN 'default-bg chunk'
    ELSE key
  END AS key_group,
  COUNT(*) AS rows
FROM kv_store
GROUP BY key_group
ORDER BY rows DESC;

-- Current probe list (raw JSON) / 当前探针列表（原始 JSON）
SELECT value FROM kv_store WHERE key = 'probes';

-- Settings, alert type (never the credentials), and authority mapping /
-- 设置、提醒类型（不含凭据）与裁决映射
SELECT key, value FROM kv_store
WHERE key IN ('settings', 'alert-settings', 'authority-config', 'count-date', 'last-full-round-at', 'node-stale-alerts');

-- Largest rows (the default-background chunks are expected to top this) /
-- 最大的行（默认背景图分块排在前面是正常的）
SELECT key, LENGTH(value) AS chars FROM kv_store ORDER BY chars DESC LIMIT 10;

-- Daily stats rows for one domain — edit the domain below /
-- 某域名的日统计行（按需改域名）
SELECT key, value FROM kv_store
WHERE key LIKE 'daily:google.com:%'
ORDER BY key DESC LIMIT 7;

-- Node reports: node id, reporting IP, received time /
-- 节点上报：节点名、上报 IP、接收时间
SELECT key, value FROM kv_store WHERE key LIKE 'node-report:%';

-- Node tokens on record (hashes only — plaintext tokens are never stored) /
-- 已登记的节点令牌（仅哈希，永不存明文）
SELECT value FROM kv_store WHERE key = 'node-tokens';

-- Password rate-limit rows (failed guesses per IP) /
-- 密码限流记录（每 IP 的猜错计数）
SELECT key, value FROM kv_store WHERE key LIKE 'auth-fail:%';

-- Whether a management password is set (hash presence only) /
-- 是否已设管理密码（只看哈希是否存在）
SELECT CASE WHEN EXISTS (SELECT 1 FROM kv_store WHERE key = 'admin-password')
  THEN 'password set' ELSE 'no password set' END AS admin_password_state;
