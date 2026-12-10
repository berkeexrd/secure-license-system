-- =============================================================================
-- Secure License System v2.0 — Safe Idempotent Reference Seed Data (MySQL 8)
--
-- IMPORTANT:
--   For standard SQLite runtime bootstrap (migrations, Ed25519 signing key
--   wrapped under MASTER_KEK, Argon2id bootstrap super_admin, and optional
--   future-dated SEED_DEMO_DATA=true), ALWAYS run:
--
--       npm run seed
--       (executes: node packages/core/dist/db/seed.js)
--
--   This reference SQL file intentionally contains ZERO passwords, ZERO secret
--   keys, ZERO active sessions, ZERO license keys, and ZERO expired dates.
-- =============================================================================

-- Baseline monotonic revocation epochs
INSERT IGNORE INTO epochs (scope, epoch) VALUES
  ('system', 1),
  ('blacklist', 1);

-- Non-secret operational defaults (secrets are strictly forbidden in system_settings)
INSERT IGNORE INTO system_settings (setting_key, setting_value, setting_type, description) VALUES
  ('clock_skew_ms', '300000', 'number', 'Maximum accepted client-server timestamp skew in milliseconds'),
  ('default_lease_ttl_seconds', '600', 'number', 'Default floating lease TTL in seconds'),
  ('default_heartbeat_interval_seconds', '120', 'number', 'Recommended client heartbeat interval in seconds'),
  ('max_login_attempts', '5', 'number', 'Consecutive failed logins before atomic account lockout'),
  ('lockout_duration_seconds', '900', 'number', 'Account lockout window duration in seconds'),
  ('max_concurrent_admin_sessions', '10', 'number', 'Maximum simultaneous active admin web sessions per user'),
  ('file_chunk_size_default', '65536', 'number', 'Default TLS v2 AEAD file transfer chunk size in bytes'),
  ('file_chunk_size_min', '4096', 'number', 'Minimum server-clamped file chunk size in bytes'),
  ('file_chunk_size_max', '262144', 'number', 'Maximum server-clamped file chunk size in bytes'),
  ('audit_checkpoint_interval', '1000', 'number', 'Number of audit entries between automatic Ed25519 checkpoints'),
  ('default_offline_cert_ttl_seconds', '259200', 'number', 'Default offline .lic certificate TTL in seconds (72 hours)'),
  ('anomaly_ip_hopping_threshold_1h', '5', 'number', 'Distinct IPs per license within 1h triggering IP_HOPPING'),
  ('anomaly_brute_force_threshold_5m', '20', 'number', 'Failed validation checks per IP within 5m triggering BRUTE_FORCE_BURST'),
  ('allow_registration', 'true', 'boolean', 'Allow end-user registration via unused license key'),
  ('maintenance_mode', 'false', 'boolean', 'Global non-admin maintenance mode toggle');
