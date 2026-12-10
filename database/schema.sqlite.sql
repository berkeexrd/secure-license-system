-- =============================================================================
-- Secure License System v2.0 — Authoritative SQLite 3 WAL Schema (29 Tables)
-- Mirrors packages/core/src/db/migrations/001_initial.ts (parity-tested).
-- =============================================================================

PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA cache_size = -64000;
PRAGMA temp_store = MEMORY;
PRAGMA mmap_size = 268435456;
PRAGMA busy_timeout = 5000;

-- 1. signing_keys
CREATE TABLE IF NOT EXISTS signing_keys (
  id                TEXT PRIMARY KEY,
  kid               TEXT NOT NULL UNIQUE,
  algorithm         TEXT NOT NULL DEFAULT 'ed25519' CHECK (algorithm IN ('ed25519')),
  public_key_b64url TEXT NOT NULL,
  private_key_enc   TEXT NOT NULL,
  status            TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'retiring', 'revoked')),
  revoke_reason     TEXT NULL,
  not_before        TEXT NULL,
  expires_at        TEXT NULL,
  created_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_signing_keys_status ON signing_keys(status, created_at DESC);

-- 2. epochs
CREATE TABLE IF NOT EXISTS epochs (
  scope      TEXT PRIMARY KEY,
  epoch      INTEGER NOT NULL DEFAULT 1,
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- 3. products
CREATE TABLE IF NOT EXISTS products (
  id                         TEXT PRIMARY KEY,
  slug                       TEXT NOT NULL UNIQUE,
  name                       TEXT NOT NULL,
  description                TEXT NULL,
  key_prefix                 TEXT NOT NULL CHECK (length(key_prefix) BETWEEN 2 AND 6),
  signing_kid                TEXT NULL REFERENCES signing_keys(kid) ON DELETE SET NULL,
  min_client_version         TEXT NULL,
  latest_client_version      TEXT NULL,
  blocked_versions_json      TEXT NULL CHECK (blocked_versions_json IS NULL OR json_valid(blocked_versions_json)),
  update_url                 TEXT NULL,
  allowed_binary_hashes_json TEXT NULL CHECK (allowed_binary_hashes_json IS NULL OR json_valid(allowed_binary_hashes_json)),
  enforce_binary_hash        INTEGER NOT NULL DEFAULT 0 CHECK (enforce_binary_hash IN (0, 1)),
  kill_switch_enabled        INTEGER NOT NULL DEFAULT 0 CHECK (kill_switch_enabled IN (0, 1)),
  kill_switch_message        TEXT NULL,
  enumeration_protection     TEXT NOT NULL DEFAULT 'STANDARD' CHECK (enumeration_protection IN ('STANDARD', 'STRICT')),
  status                     TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived')),
  created_at                 TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at                 TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_products_status ON products(status, created_at DESC);

-- 4. entitlements
CREATE TABLE IF NOT EXISTS entitlements (
  id          TEXT PRIMARY KEY,
  product_id  TEXT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
  slug        TEXT NOT NULL,
  name        TEXT NOT NULL,
  description TEXT NULL,
  created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  UNIQUE (product_id, slug)
);

-- 5. policies
CREATE TABLE IF NOT EXISTS policies (
  id                           TEXT PRIMARY KEY,
  product_id                   TEXT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
  name                         TEXT NOT NULL,
  model                        TEXT NOT NULL CHECK (model IN ('PERPETUAL', 'SUBSCRIPTION', 'TRIAL', 'FLOATING', 'NODE_LOCKED', 'METERED')),
  duration_seconds             INTEGER NULL,
  expiration_basis             TEXT NOT NULL DEFAULT 'FROM_CREATION' CHECK (expiration_basis IN ('FROM_CREATION', 'FROM_FIRST_VALIDATION', 'FROM_FIRST_ACTIVATION', 'FROM_FIRST_DOWNLOAD', 'FROM_FIRST_USE')),
  max_machines                 INTEGER NULL,
  max_processes                INTEGER NULL,
  max_cores                    INTEGER NULL,
  max_memory_bytes             INTEGER NULL,
  max_disk_bytes               INTEGER NULL,
  max_uses                     INTEGER NULL,
  lease_ttl_seconds            INTEGER NOT NULL DEFAULT 600,
  heartbeat_interval_seconds   INTEGER NOT NULL DEFAULT 120,
  cull_strategy                TEXT NOT NULL DEFAULT 'DEACTIVATE_DEAD' CHECK (cull_strategy IN ('DEACTIVATE_DEAD', 'KEEP_DEAD')),
  resurrection_strategy        TEXT NOT NULL DEFAULT 'NO_REVIVE' CHECK (resurrection_strategy IN ('NO_REVIVE', '1_MINUTE_REVIVE', '2_MINUTE_REVIVE', '5_MINUTE_REVIVE', '10_MINUTE_REVIVE', '15_MINUTE_REVIVE', 'ALWAYS_REVIVE')),
  overage_strategy             TEXT NOT NULL DEFAULT 'NO_OVERAGE' CHECK (overage_strategy IN ('NO_OVERAGE', 'ALLOW_1_25X_OVERAGE', 'ALLOW_1_5X_OVERAGE', 'ALLOW_2X_OVERAGE')),
  leasing_strategy             TEXT NOT NULL DEFAULT 'PER_MACHINE' CHECK (leasing_strategy IN ('PER_MACHINE', 'PER_INSTANCE')),
  hwid_matching_strategy       TEXT NOT NULL DEFAULT 'EXACT' CHECK (hwid_matching_strategy IN ('EXACT', 'FUZZY_MOST', 'FUZZY_TWO', 'LOOSE', 'WEIGHTED_SCORE')),
  hwid_uniqueness_strategy     TEXT NOT NULL DEFAULT 'UNIQUE_PER_MACHINE' CHECK (hwid_uniqueness_strategy IN ('UNIQUE_PER_MACHINE', 'UNIQUE_PER_LICENSE', 'UNIQUE_PER_POLICY', 'UNIQUE_PER_PRODUCT', 'UNIQUE_PER_ACCOUNT')),
  allow_offline                INTEGER NOT NULL DEFAULT 0 CHECK (allow_offline IN (0, 1)),
  offline_cert_ttl_seconds     INTEGER NOT NULL DEFAULT 259200,
  offline_response_ttl_seconds INTEGER NOT NULL DEFAULT 259200,
  allow_borrow                 INTEGER NOT NULL DEFAULT 0 CHECK (allow_borrow IN (0, 1)),
  max_borrow_seconds           INTEGER NOT NULL DEFAULT 604800,
  block_vms                    INTEGER NOT NULL DEFAULT 0 CHECK (block_vms IN (0, 1)),
  protected                    INTEGER NOT NULL DEFAULT 0 CHECK (protected IN (0, 1)),
  max_hwid_resets              INTEGER NULL,
  hwid_reset_cooldown_hours    INTEGER NOT NULL DEFAULT 24,
  rate_limit_rpm               INTEGER NULL,
  grace_period_seconds         INTEGER NOT NULL DEFAULT 0,
  created_at                   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at                   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_policies_product ON policies(product_id, created_at DESC);

-- 6. policy_entitlements
CREATE TABLE IF NOT EXISTS policy_entitlements (
  policy_id                TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  entitlement_id           TEXT NOT NULL REFERENCES entitlements(id) ON DELETE CASCADE,
  default_duration_seconds INTEGER NULL,
  default_max_uses         INTEGER NULL,
  PRIMARY KEY (policy_id, entitlement_id)
);

-- 7. users
CREATE TABLE IF NOT EXISTS users (
  id                TEXT PRIMARY KEY,
  username          TEXT NOT NULL UNIQUE COLLATE NOCASE,
  email             TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash     TEXT NOT NULL,
  role              TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('super_admin', 'admin', 'reseller', 'support', 'auditor', 'user')),
  status            TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'banned')),
  ban_reason        TEXT NULL,
  totp_secret_enc   TEXT NULL,
  totp_enabled      INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0, 1)),
  backup_codes_json TEXT NULL CHECK (backup_codes_json IS NULL OR json_valid(backup_codes_json)),
  token_version     INTEGER NOT NULL DEFAULT 1,
  login_attempts    INTEGER NOT NULL DEFAULT 0,
  locked_until      TEXT NULL,
  last_login_at     TEXT NULL,
  created_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_users_role_status ON users(role, status);
CREATE INDEX IF NOT EXISTS idx_users_created_at ON users(created_at DESC);

-- 8. licenses
CREATE TABLE IF NOT EXISTS licenses (
  id                    TEXT PRIMARY KEY,
  product_id            TEXT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
  policy_id             TEXT NOT NULL REFERENCES policies(id) ON DELETE RESTRICT,
  user_id               TEXT NULL REFERENCES users(id) ON DELETE SET NULL,
  batch_id              TEXT NULL,
  key_prefix            TEXT NOT NULL,
  key_last4             TEXT NOT NULL,
  key_hash              TEXT NOT NULL UNIQUE,
  pepper_version        INTEGER NOT NULL DEFAULT 1,
  status                TEXT NOT NULL DEFAULT 'inactive' CHECK (status IN ('inactive', 'active', 'suspended', 'frozen', 'expired', 'revoked', 'banned')),
  protected             INTEGER NULL CHECK (protected IS NULL OR protected IN (0, 1)),
  max_machines_override INTEGER NULL,
  max_uses_override     INTEGER NULL,
  uses                  INTEGER NOT NULL DEFAULT 0,
  hwid_resets_used      INTEGER NOT NULL DEFAULT 0,
  last_hwid_reset_at    TEXT NULL,
  refresh_seq           INTEGER NOT NULL DEFAULT 0,
  starts_at             TEXT NULL,
  expires_at            TEXT NULL,
  frozen_at             TEXT NULL,
  frozen_remaining_sec  INTEGER NULL,
  first_validated_at    TEXT NULL,
  first_activated_at    TEXT NULL,
  revoked_at            TEXT NULL,
  revoke_reason         TEXT NULL,
  metadata_json         TEXT NULL CHECK (metadata_json IS NULL OR json_valid(metadata_json)),
  note                  TEXT NULL,
  created_by            TEXT NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_licenses_product_status_expires ON licenses(product_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_licenses_key_prefix ON licenses(key_prefix);
CREATE INDEX IF NOT EXISTS idx_licenses_user_id ON licenses(user_id);
CREATE INDEX IF NOT EXISTS idx_licenses_policy_id ON licenses(policy_id);
CREATE INDEX IF NOT EXISTS idx_licenses_batch_id ON licenses(batch_id) WHERE batch_id IS NOT NULL;

-- 9. license_entitlements
CREATE TABLE IF NOT EXISTS license_entitlements (
  license_id     TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  entitlement_id TEXT NOT NULL REFERENCES entitlements(id) ON DELETE CASCADE,
  expires_at     TEXT NULL,
  max_uses       INTEGER NULL,
  uses           INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (license_id, entitlement_id)
);

-- 10. machines
CREATE TABLE IF NOT EXISTS machines (
  id                TEXT PRIMARY KEY,
  license_id        TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  product_id        TEXT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
  policy_id         TEXT NOT NULL REFERENCES policies(id) ON DELETE RESTRICT,
  fingerprint_hash  TEXT NOT NULL,
  name              TEXT NULL,
  platform          TEXT NULL,
  os_info           TEXT NULL,
  ip_address        TEXT NULL,
  cores             INTEGER NULL,
  memory_bytes      INTEGER NULL,
  disk_bytes        INTEGER NULL,
  is_vm             INTEGER NOT NULL DEFAULT 0 CHECK (is_vm IN (0, 1)),
  conditions_json   TEXT NULL CHECK (conditions_json IS NULL OR json_valid(conditions_json)),
  meta_json         TEXT NULL CHECK (meta_json IS NULL OR json_valid(meta_json)),
  status            TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'dead', 'deactivated', 'revoked')),
  last_heartbeat_at TEXT NULL,
  heartbeat_dead_at TEXT NULL,
  activated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  last_seen_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  deactivated_at    TEXT NULL,
  UNIQUE (license_id, fingerprint_hash)
);
CREATE INDEX IF NOT EXISTS idx_machines_license_status ON machines(license_id, status);
CREATE INDEX IF NOT EXISTS idx_machines_policy_fp ON machines(policy_id, fingerprint_hash);
CREATE INDEX IF NOT EXISTS idx_machines_product_fp ON machines(product_id, fingerprint_hash);
CREATE INDEX IF NOT EXISTS idx_machines_fp ON machines(fingerprint_hash);

-- 11. machine_components
CREATE TABLE IF NOT EXISTS machine_components (
  id             TEXT PRIMARY KEY,
  machine_id     TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
  license_id     TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  product_id     TEXT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
  policy_id      TEXT NOT NULL REFERENCES policies(id) ON DELETE RESTRICT,
  component_type TEXT NOT NULL CHECK (component_type IN ('cpu_id', 'motherboard', 'disk', 'os_machine_id', 'mac', 'custom')),
  component_hash TEXT NOT NULL,
  created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  UNIQUE (machine_id, component_type)
);
CREATE INDEX IF NOT EXISTS idx_mc_machine ON machine_components(machine_id);
CREATE INDEX IF NOT EXISTS idx_mc_license ON machine_components(license_id);
CREATE INDEX IF NOT EXISTS idx_mc_policy_hash ON machine_components(policy_id, component_hash);
CREATE INDEX IF NOT EXISTS idx_mc_product_hash ON machine_components(product_id, component_hash);

-- 12. leases
CREATE TABLE IF NOT EXISTS leases (
  id                TEXT PRIMARY KEY,
  token_hash        TEXT NOT NULL UNIQUE,
  license_id        TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  machine_id        TEXT NULL REFERENCES machines(id) ON DELETE CASCADE,
  product_id        TEXT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
  user_id           TEXT NULL REFERENCES users(id) ON DELETE SET NULL,
  instance_id       TEXT NULL,
  session_type      TEXT NOT NULL DEFAULT 'client_http' CHECK (session_type IN ('client_http', 'client_tls', 'borrow', 'portal')),
  client_ip         TEXT NULL,
  client_version    TEXT NULL,
  last_seq          INTEGER NOT NULL DEFAULT 0,
  epoch_at_issue    INTEGER NOT NULL DEFAULT 1,
  is_borrowed       INTEGER NOT NULL DEFAULT 0 CHECK (is_borrowed IN (0, 1)),
  status            TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'expired', 'dead', 'released', 'revoked')),
  issued_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  expires_at        TEXT NOT NULL,
  last_heartbeat_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  dead_at           TEXT NULL,
  revoked_at        TEXT NULL,
  revoke_reason     TEXT NULL
);
CREATE INDEX IF NOT EXISTS idx_leases_license_status_expires ON leases(license_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_leases_active_expires ON leases(expires_at) WHERE status = 'active';
CREATE INDEX IF NOT EXISTS idx_leases_machine_status ON leases(machine_id, status);
CREATE INDEX IF NOT EXISTS idx_leases_user_status ON leases(user_id, status) WHERE user_id IS NOT NULL;

-- 13. admin_sessions
CREATE TABLE IF NOT EXISTS admin_sessions (
  id               TEXT PRIMARY KEY,
  token_hash       TEXT NOT NULL UNIQUE,
  csrf_token_hash  TEXT NOT NULL,
  user_id          TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_version    INTEGER NOT NULL DEFAULT 1,
  client_ip        TEXT NULL,
  user_agent       TEXT NULL,
  totp_verified    INTEGER NOT NULL DEFAULT 0 CHECK (totp_verified IN (0, 1)),
  issued_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  expires_at       TEXT NOT NULL,
  last_activity_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  revoked_at       TEXT NULL
);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_user ON admin_sessions(user_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at) WHERE revoked_at IS NULL;

-- 14. api_keys
CREATE TABLE IF NOT EXISTS api_keys (
  id               TEXT PRIMARY KEY,
  public_id        TEXT NOT NULL UNIQUE,
  key_hash         TEXT NOT NULL UNIQUE,
  environment      TEXT NOT NULL CHECK (environment IN ('live', 'test')),
  name             TEXT NOT NULL,
  scopes_json      TEXT NOT NULL CHECK (json_valid(scopes_json)),
  product_ids_json TEXT NULL CHECK (product_ids_json IS NULL OR json_valid(product_ids_json)),
  allowed_ips_json TEXT NULL CHECK (allowed_ips_json IS NULL OR json_valid(allowed_ips_json)),
  created_by       TEXT NULL REFERENCES users(id) ON DELETE SET NULL,
  expires_at       TEXT NULL,
  last_used_at     TEXT NULL,
  revoked_at       TEXT NULL,
  created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_api_keys_revoked ON api_keys(revoked_at, expires_at);

-- 15. files
CREATE TABLE IF NOT EXISTS files (
  id                   TEXT PRIMARY KEY,
  product_id           TEXT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
  fileid               TEXT NOT NULL,
  filename             TEXT NOT NULL,
  storage_name         TEXT NOT NULL UNIQUE,
  mime_type            TEXT NOT NULL DEFAULT 'application/octet-stream',
  description          TEXT NULL,
  version              TEXT NULL,
  file_size            INTEGER NOT NULL,
  sha256_hash          TEXT NOT NULL,
  dek_wrapped          TEXT NOT NULL,
  iv_hex               TEXT NOT NULL,
  auth_tag_hex         TEXT NOT NULL,
  required_entitlement TEXT NULL,
  is_active            INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
  download_count       INTEGER NOT NULL DEFAULT 0,
  uploaded_by          TEXT NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at           TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at           TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_files_active_fileid ON files(product_id, fileid) WHERE is_active = 1;
CREATE INDEX IF NOT EXISTS idx_files_product_active ON files(product_id, is_active, created_at DESC);

-- 16. file_roles
CREATE TABLE IF NOT EXISTS file_roles (
  file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
  role    TEXT NOT NULL CHECK (role IN ('super_admin', 'admin', 'reseller', 'support', 'auditor', 'user')),
  PRIMARY KEY (file_id, role)
);
CREATE INDEX IF NOT EXISTS idx_file_roles_role ON file_roles(role, file_id);

-- 17. download_tickets
CREATE TABLE IF NOT EXISTS download_tickets (
  id         TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  file_id    TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
  lease_id   TEXT NOT NULL REFERENCES leases(id) ON DELETE CASCADE,
  license_id TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  expires_at TEXT NOT NULL,
  used_at    TEXT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_download_tickets_expires ON download_tickets(expires_at) WHERE used_at IS NULL;

-- 18. download_logs
CREATE TABLE IF NOT EXISTS download_logs (
  id            TEXT PRIMARY KEY,
  file_id       TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
  license_id    TEXT NULL REFERENCES licenses(id) ON DELETE SET NULL,
  user_id       TEXT NULL REFERENCES users(id) ON DELETE SET NULL,
  lease_id      TEXT NULL,
  client_ip     TEXT NULL,
  file_size     INTEGER NOT NULL DEFAULT 0,
  bytes_sent    INTEGER NOT NULL DEFAULT 0,
  status        TEXT NOT NULL DEFAULT 'started' CHECK (status IN ('started', 'completed', 'failed', 'cancelled')),
  error_message TEXT NULL,
  started_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  completed_at  TEXT NULL
);
CREATE INDEX IF NOT EXISTS idx_download_logs_file_started ON download_logs(file_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_download_logs_status_started ON download_logs(status, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_download_logs_license ON download_logs(license_id, started_at DESC);

-- 19. runtime_variables
CREATE TABLE IF NOT EXISTS runtime_variables (
  id                   TEXT PRIMARY KEY,
  product_id           TEXT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
  scope                TEXT NOT NULL CHECK (scope IN ('product', 'policy', 'license', 'user')),
  scope_id             TEXT NOT NULL,
  var_key              TEXT NOT NULL,
  var_value_enc        TEXT NOT NULL,
  is_secret            INTEGER NOT NULL DEFAULT 0 CHECK (is_secret IN (0, 1)),
  required_entitlement TEXT NULL,
  updated_by           TEXT NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at           TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at           TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  UNIQUE (product_id, scope, scope_id, var_key)
);
CREATE INDEX IF NOT EXISTS idx_runtime_vars_lookup ON runtime_variables(product_id, scope, scope_id);

-- 20. blacklists
CREATE TABLE IF NOT EXISTS blacklists (
  id         TEXT PRIMARY KEY,
  product_id TEXT NULL REFERENCES products(id) ON DELETE CASCADE,
  type       TEXT NOT NULL CHECK (type IN ('ip', 'cidr', 'asn', 'hwid', 'component_hash', 'user_id', 'email_hash', 'key_prefix', 'username')),
  value      TEXT NOT NULL,
  value_hash TEXT NOT NULL,
  reason     TEXT NULL,
  expires_at TEXT NULL,
  created_by TEXT NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_blacklists_lookup ON blacklists(type, value_hash, product_id);
CREATE INDEX IF NOT EXISTS idx_blacklists_product_expires ON blacklists(product_id, expires_at);

-- 21. anomaly_alerts
CREATE TABLE IF NOT EXISTS anomaly_alerts (
  id           TEXT PRIMARY KEY,
  product_id   TEXT NULL REFERENCES products(id) ON DELETE CASCADE,
  license_id   TEXT NULL REFERENCES licenses(id) ON DELETE SET NULL,
  rule         TEXT NOT NULL CHECK (rule IN ('IP_HOPPING', 'KEY_SHARING_SUSPECTED', 'BRUTE_FORCE_BURST', 'REPLAY_SPIKE', 'GEO_ASN_JUMP')),
  severity     TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  action_taken TEXT NOT NULL CHECK (action_taken IN ('LOG_ONLY', 'FLAG_ALERT', 'AUTO_SUSPEND', 'AUTO_BAN')),
  client_ip    TEXT NULL,
  details_json TEXT NULL CHECK (details_json IS NULL OR json_valid(details_json)),
  resolved_at  TEXT NULL,
  resolved_by  TEXT NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_anomalies_resolved_created ON anomaly_alerts(resolved_at, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_anomalies_product_severity ON anomaly_alerts(product_id, severity, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_anomalies_license ON anomaly_alerts(license_id, created_at DESC);

-- 22. webhooks
CREATE TABLE IF NOT EXISTS webhooks (
  id                  TEXT PRIMARY KEY,
  product_id          TEXT NULL REFERENCES products(id) ON DELETE CASCADE,
  name                TEXT NOT NULL,
  mode                TEXT NOT NULL DEFAULT 'outbound_event' CHECK (mode IN ('outbound_event', 'client_proxy')),
  url                 TEXT NOT NULL,
  secret_enc          TEXT NOT NULL,
  prev_secret_enc     TEXT NULL,
  secret_rotate_until TEXT NULL,
  events_json         TEXT NOT NULL CHECK (json_valid(events_json)),
  headers_enc         TEXT NULL,
  is_active           INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
  failure_count       INTEGER NOT NULL DEFAULT 0,
  last_status_code    INTEGER NULL,
  last_triggered_at   TEXT NULL,
  created_by          TEXT NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_webhooks_active_mode ON webhooks(is_active, mode, product_id);

-- 23. webhook_deliveries
CREATE TABLE IF NOT EXISTS webhook_deliveries (
  id               TEXT PRIMARY KEY,
  message_id       TEXT NOT NULL,
  webhook_id       TEXT NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
  event_type       TEXT NOT NULL,
  payload_json     TEXT NOT NULL CHECK (json_valid(payload_json)),
  status           TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'delivered', 'retrying', 'dead_letter', 'failed')),
  http_status      INTEGER NULL,
  latency_ms       INTEGER NULL,
  attempt          INTEGER NOT NULL DEFAULT 0,
  max_attempts     INTEGER NOT NULL DEFAULT 10,
  next_retry_at    TEXT NULL,
  error_message    TEXT NULL,
  response_snippet TEXT NULL,
  created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_wh_deliv_poll ON webhook_deliveries(status, next_retry_at) WHERE status IN ('pending', 'retrying');
CREATE INDEX IF NOT EXISTS idx_wh_deliv_webhook_created ON webhook_deliveries(webhook_id, created_at DESC);

-- 24. audit_logs (strictly append-only; NO foreign keys with ON DELETE cascades!)
CREATE TABLE IF NOT EXISTS audit_logs (
  id            TEXT PRIMARY KEY,
  sequence      INTEGER NOT NULL UNIQUE,
  timestamp     TEXT NOT NULL,
  actor_type    TEXT NOT NULL CHECK (actor_type IN ('admin', 'api_key', 'client', 'system')),
  actor_id      TEXT NOT NULL,
  action        TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id   TEXT NOT NULL,
  product_id    TEXT NULL,
  severity      TEXT NOT NULL DEFAULT 'low' CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  client_ip     TEXT NULL,
  user_agent    TEXT NULL,
  metadata_json TEXT NULL CHECK (metadata_json IS NULL OR json_valid(metadata_json)),
  prev_hash     TEXT NOT NULL,
  entry_hash    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action_ts ON audit_logs(action, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_severity_ts ON audit_logs(severity, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_product_ts ON audit_logs(product_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_resource ON audit_logs(resource_type, resource_id);

CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_update
BEFORE UPDATE ON audit_logs
BEGIN
  SELECT RAISE(ABORT, 'audit_logs is append-only and immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_delete
BEFORE DELETE ON audit_logs
BEGIN
  SELECT RAISE(ABORT, 'audit_logs is append-only and immutable');
END;

-- 25. audit_checkpoints
CREATE TABLE IF NOT EXISTS audit_checkpoints (
  id             TEXT PRIMARY KEY,
  up_to_sequence INTEGER NOT NULL UNIQUE,
  head_hash      TEXT NOT NULL,
  kid            TEXT NOT NULL,
  signature      TEXT NOT NULL,
  created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- 26. license_history
CREATE TABLE IF NOT EXISTS license_history (
  id             TEXT PRIMARY KEY,
  license_id     TEXT NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
  action         TEXT NOT NULL,
  old_state_json TEXT NULL CHECK (old_state_json IS NULL OR json_valid(old_state_json)),
  new_state_json TEXT NULL CHECK (new_state_json IS NULL OR json_valid(new_state_json)),
  actor_user_id  TEXT NULL REFERENCES users(id) ON DELETE SET NULL,
  reason         TEXT NULL,
  created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_license_history_lic_created ON license_history(license_id, created_at DESC);

-- 27. validation_logs
CREATE TABLE IF NOT EXISTS validation_logs (
  id               TEXT PRIMARY KEY,
  product_id       TEXT NULL,
  license_id       TEXT NULL,
  key_prefix       TEXT NULL,
  endpoint         TEXT NOT NULL,
  code             TEXT NOT NULL,
  valid            INTEGER NOT NULL CHECK (valid IN (0, 1)),
  client_ip        TEXT NULL,
  fingerprint_hash TEXT NULL,
  client_version   TEXT NULL,
  latency_ms       REAL NOT NULL DEFAULT 0,
  created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_validation_logs_created ON validation_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_validation_logs_product_created ON validation_logs(product_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_validation_logs_code_created ON validation_logs(code, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_validation_logs_license_created ON validation_logs(license_id, created_at DESC);

-- 28. nonces
CREATE TABLE IF NOT EXISTS nonces (
  nonce_hash TEXT PRIMARY KEY,
  purpose    TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nonces_expires ON nonces(expires_at);

-- 29. system_settings (NEVER stores secrets)
CREATE TABLE IF NOT EXISTS system_settings (
  setting_key   TEXT PRIMARY KEY,
  setting_value TEXT NOT NULL,
  setting_type  TEXT NOT NULL DEFAULT 'string' CHECK (setting_type IN ('string', 'number', 'boolean', 'json')),
  description   TEXT NULL,
  updated_by    TEXT NULL REFERENCES users(id) ON DELETE SET NULL,
  updated_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
