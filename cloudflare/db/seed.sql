-- ============================================================================
-- Domain Probe Monitoring — seed data (safe defaults, no secrets)
-- 域名探针监控 — 种子数据（安全默认值，不含任何密钥）
--
-- How to apply / 如何执行：
--   wrangler d1 execute domain-probe-monitoring --remote --file cloudflare/db/seed.sql
--   (run schema.sql first / 先执行 schema.sql)
--
-- Every statement uses ON CONFLICT DO NOTHING: re-running this file
-- never overwrites live state, secrets, or the management password.
-- 全部语句均为 ON CONFLICT DO NOTHING：重复执行不会覆盖线上状态、
-- 密钥或管理密码。
--
-- Notes / 说明：
-- - Bare {"domain": ...} probe objects are valid: the Worker fills in
--   defaults (status, streaks, history) on load.
--   裸域名对象合法：Worker 加载时会自动补全默认值。
-- - No alert settings, password, node token, or authority mapping is
--   seeded here — those are set from the page / Nodes panel by the
--   operator. 不在这里预置提醒设置、密码、节点令牌或裁决映射。
-- ============================================================================

INSERT INTO kv_store (key, value) VALUES (
  'probes',
  '[{"domain":"google.com"},{"domain":"github.com"},{"domain":"cloudflare.com"},{"domain":"baidu.com"},{"domain":"lrt.doc.hidns.vip"}]'
) ON CONFLICT(key) DO NOTHING;

INSERT INTO kv_store (key, value) VALUES (
  'settings',
  '{"pollIntervalMs":30000}'
) ON CONFLICT(key) DO NOTHING;
