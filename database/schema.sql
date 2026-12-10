-- =============================================================================
-- Secure License System v2.0 — Reference MySQL 8.0+ Schema (29 Tables)
-- Usage: mysql -u <user> -p <database> < database/schema.sql
--
-- Design invariants:
--   - All 29 tables match database/schema.sqlite.sql and PROJECT.md §2
--   - Idempotent CREATE TABLE IF NOT EXISTS; no hardcoded USE or SET GLOBAL
--   - DATETIME(3) everywhere (no TIMESTAMP Y2038 hazard)
--   - Zero B-tree indexes on JSON columns; zero redundant duplicate UNIQUE indexes
--   - STORED generated column `active_fileid` emulates partial unique active fileid
--   - audit_logs has zero cascading FKs + BEFORE UPDATE/DELETE immutability triggers
-- =============================================================================

-- 1. signing_keys
CREATE TABLE IF NOT EXISTS signing_keys (
  id                VARCHAR(64) NOT NULL PRIMARY KEY,
  kid               VARCHAR(64) NOT NULL,
  algorithm         VARCHAR(32) NOT NULL DEFAULT 'ed25519',
  public_key_b64url VARCHAR(64) NOT NULL,
  private_key_enc   TEXT NOT NULL,
  status            VARCHAR(16) NOT NULL DEFAULT 'active',
  revoke_reason     TEXT NULL,
  not_before        DATETIME(3) NULL,
  expires_at        DATETIME(3) NULL,
  created_at        DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  UNIQUE KEY uq_signing_keys_kid (kid),
  INDEX idx_signing_keys_status (status, created_at),
  CHECK (algorithm IN ('ed25519')),
  CHECK (status IN ('active', 'retiring', 'revoked'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. epochs
CREATE TABLE IF NOT EXISTS epochs (
  scope      VARCHAR(128) NOT NULL PRIMARY KEY,
  epoch      BIGINT NOT NULL DEFAULT 1,
  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. products
CREATE TABLE IF NOT EXISTS products (
  id                         VARCHAR(64) NOT NULL PRIMARY KEY,
  slug                       VARCHAR(100) NOT NULL,
  name                       VARCHAR(255) NOT NULL,
  description                TEXT NULL,
  key_prefix                 VARCHAR(12) NOT NULL,
  signing_kid                VARCHAR(64) NULL,
  min_client_version         VARCHAR(64) NULL,
  latest_client_version      VARCHAR(64) NULL,
  blocked_versions_json      JSON NULL,
  update_url                 VARCHAR(2048) NULL,
  allowed_binary_hashes_json JSON NULL,
  enforce_binary_hash        TINYINT(1) NOT NULL DEFAULT 0,
  kill_switch_enabled        TINYINT(1) NOT NULL DEFAULT 0,
  kill_switch_message        TEXT NULL,
  enumeration_protection     VARCHAR(16) NOT NULL DEFAULT 'STANDARD',
  status                     VARCHAR(16) NOT NULL DEFAULT 'active',
  created_at                 DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at                 DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  UNIQUE KEY uq_products_slug (slug),
  INDEX idx_products_status (status, created_at),
  CONSTRAINT fk_products_signing_kid FOREIGN KEY (signing_kid) REFERENCES signing_keys(kid) ON DELETE SET NULL,
  CHECK (CHAR_LENGTH(key_prefix) BETWEEN 2 AND 6),
  CHECK (enumeration_protection IN ('STANDARD', 'STRICT')),
  CHECK (status IN ('active', 'archived'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. entitlements
CREATE TABLE IF NOT EXISTS entitlements (
  id          VARCHAR(64) NOT NULL PRIMARY KEY,
  product_id  VARCHAR(64) NOT NULL,
  slug        VARCHAR(100) NOT NULL,
  name        VARCHAR(255) NOT NULL,
  description TEXT NULL,
  created_at  DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  UNIQUE KEY uq_entitlements_product_slug (product_id, slug),
  CONSTRAINT fk_entitlements_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 5. policies
CREATE TABLE IF NOT EXISTS policies (
  id                           VARCHAR(64) NOT NULL PRIMARY KEY,
  product_id                   VARCHAR(64) NOT NULL,
  name                         VARCHAR(255) NOT NULL,
  model                        VARCHAR(32) NOT NULL,
  duration_seconds             BIGINT NULL,
  expiration_basis             VARCHAR(32) NOT NULL DEFAULT 'FROM_CREATION',
  max_machines                 INT NULL,
  max_processes                INT NULL,
  max_cores                    INT NULL,
  max_memory_bytes             BIGINT NULL,
  max_disk_bytes               BIGINT NULL,
  max_uses                     BIGINT NULL,
  lease_ttl_seconds            INT NOT NULL DEFAULT 600,
  heartbeat_interval_seconds   INT NOT NULL DEFAULT 120,
  cull_strategy                VARCHAR(32) NOT NULL DEFAULT 'DEACTIVATE_DEAD',
  resurrection_strategy        VARCHAR(32) NOT NULL DEFAULT 'NO_REVIVE',
  overage_strategy             VARCHAR(32) NOT NULL DEFAULT 'NO_OVERAGE',
  leasing_strategy             VARCHAR(32) NOT NULL DEFAULT 'PER_MACHINE',
  hwid_matching_strategy       VARCHAR(32) NOT NULL DEFAULT 'EXACT',
  hwid_uniqueness_strategy     VARCHAR(32) NOT NULL DEFAULT 'UNIQUE_PER_MACHINE',
  allow_offline                TINYINT(1) NOT NULL DEFAULT 0,
  offline_cert_ttl_seconds     INT NOT NULL DEFAULT 259200,
  offline_response_ttl_seconds INT NOT NULL DEFAULT 259200,
  allow_borrow                 TINYINT(1) NOT NULL DEFAULT 0,
  max_borrow_seconds           INT NOT NULL DEFAULT 604800,
  block_vms                    TINYINT(1) NOT NULL DEFAULT 0,
  protected                    TINYINT(1) NOT NULL DEFAULT 0,
  max_hwid_resets              INT NULL,
  hwid_reset_cooldown_hours    INT NOT NULL DEFAULT 24,
  rate_limit_rpm               INT NULL,
  grace_period_seconds         INT NOT NULL DEFAULT 0,
  created_at                   DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at                   DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  INDEX idx_policies_product (product_id, created_at),
  CONSTRAINT fk_policies_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE,
  CHECK (model IN ('PERPETUAL', 'SUBSCRIPTION', 'TRIAL', 'FLOATING', 'NODE_LOCKED', 'METERED')),
  CHECK (expiration_basis IN ('FROM_CREATION', 'FROM_FIRST_VALIDATION', 'FROM_FIRST_ACTIVATION', 'FROM_FIRST_DOWNLOAD', 'FROM_FIRST_USE')),
  CHECK (cull_strategy IN ('DEACTIVATE_DEAD', 'KEEP_DEAD')),
  CHECK (resurrection_strategy IN ('NO_REVIVE', '1_MINUTE_REVIVE', '2_MINUTE_REVIVE', '5_MINUTE_REVIVE', '10_MINUTE_REVIVE', '15_MINUTE_REVIVE', 'ALWAYS_REVIVE')),
  CHECK (overage_strategy IN ('NO_OVERAGE', 'ALLOW_1_25X_OVERAGE', 'ALLOW_1_5X_OVERAGE', 'ALLOW_2X_OVERAGE')),
  CHECK (leasing_strategy IN ('PER_MACHINE', 'PER_INSTANCE')),
  CHECK (hwid_matching_strategy IN ('EXACT', 'FUZZY_MOST', 'FUZZY_TWO', 'LOOSE', 'WEIGHTED_SCORE')),
  CHECK (hwid_uniqueness_strategy IN ('UNIQUE_PER_MACHINE', 'UNIQUE_PER_LICENSE', 'UNIQUE_PER_POLICY', 'UNIQUE_PER_PRODUCT', 'UNIQUE_PER_ACCOUNT'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 6. policy_entitlements
CREATE TABLE IF NOT EXISTS policy_entitlements (
  policy_id                VARCHAR(64) NOT NULL,
  entitlement_id           VARCHAR(64) NOT NULL,
  default_duration_seconds BIGINT NULL,
  default_max_uses         BIGINT NULL,
  PRIMARY KEY (policy_id, entitlement_id),
  CONSTRAINT fk_pe_policy FOREIGN KEY (policy_id) REFERENCES policies(id) ON DELETE CASCADE,
  CONSTRAINT fk_pe_entitlement FOREIGN KEY (entitlement_id) REFERENCES entitlements(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 7. users
CREATE TABLE IF NOT EXISTS users (
  id                VARCHAR(64) NOT NULL PRIMARY KEY,
  username          VARCHAR(64) NOT NULL,
  email             VARCHAR(255) NOT NULL,
  password_hash     VARCHAR(255) NOT NULL,
  role              VARCHAR(32) NOT NULL DEFAULT 'user',
  status            VARCHAR(16) NOT NULL DEFAULT 'active',
  ban_reason        TEXT NULL,
  totp_secret_enc   TEXT NULL,
  totp_enabled      TINYINT(1) NOT NULL DEFAULT 0,
  backup_codes_json JSON NULL,
  token_version     INT NOT NULL DEFAULT 1,
  login_attempts    INT NOT NULL DEFAULT 0,
  locked_until      DATETIME(3) NULL,
  last_login_at     DATETIME(3) NULL,
  created_at        DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at        DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  UNIQUE KEY uq_users_username (username),
  UNIQUE KEY uq_users_email (email),
  INDEX idx_users_role_status (role, status),
  INDEX idx_users_created_at (created_at),
  CHECK (role IN ('super_admin', 'admin', 'reseller', 'support', 'auditor', 'user')),
  CHECK (status IN ('active', 'suspended', 'banned'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 8. licenses
CREATE TABLE IF NOT EXISTS licenses (
  id                    VARCHAR(64) NOT NULL PRIMARY KEY,
  product_id            VARCHAR(64) NOT NULL,
  policy_id             VARCHAR(64) NOT NULL,
  user_id               VARCHAR(64) NULL,
  batch_id              VARCHAR(64) NULL,
  key_prefix            VARCHAR(24) NOT NULL,
  key_last4             VARCHAR(8) NOT NULL,
  key_hash              CHAR(64) NOT NULL,
  pepper_version        INT NOT NULL DEFAULT 1,
  status                VARCHAR(16) NOT NULL DEFAULT 'inactive',
  protected             TINYINT(1) NULL,
  max_machines_override INT NULL,
  max_uses_override     BIGINT NULL,
  uses                  BIGINT NOT NULL DEFAULT 0,
  hwid_resets_used      INT NOT NULL DEFAULT 0,
  last_hwid_reset_at    DATETIME(3) NULL,
  refresh_seq           INT NOT NULL DEFAULT 0,
  starts_at             DATETIME(3) NULL,
  expires_at            DATETIME(3) NULL,
  frozen_at             DATETIME(3) NULL,
  frozen_remaining_sec  BIGINT NULL,
  first_validated_at    DATETIME(3) NULL,
  first_activated_at    DATETIME(3) NULL,
  revoked_at            DATETIME(3) NULL,
  revoke_reason         TEXT NULL,
  metadata_json         JSON NULL,
  note                  TEXT NULL,
  created_by            VARCHAR(64) NULL,
  created_at            DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at            DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  UNIQUE KEY uq_licenses_key_hash (key_hash),
  INDEX idx_licenses_product_status_expires (product_id, status, expires_at),
  INDEX idx_licenses_key_prefix (key_prefix),
  INDEX idx_licenses_user_id (user_id),
  INDEX idx_licenses_policy_id (policy_id),
  INDEX idx_licenses_batch_id (batch_id),
  CONSTRAINT fk_licenses_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE,
  CONSTRAINT fk_licenses_policy FOREIGN KEY (policy_id) REFERENCES policies(id) ON DELETE RESTRICT,
  CONSTRAINT fk_licenses_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
  CONSTRAINT fk_licenses_created_by FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL,
  CHECK (status IN ('inactive', 'active', 'suspended', 'frozen', 'expired', 'revoked', 'banned'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 9. license_entitlements
CREATE TABLE IF NOT EXISTS license_entitlements (
  license_id     VARCHAR(64) NOT NULL,
  entitlement_id VARCHAR(64) NOT NULL,
  expires_at     DATETIME(3) NULL,
  max_uses       BIGINT NULL,
  uses           BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (license_id, entitlement_id),
  CONSTRAINT fk_le_license FOREIGN KEY (license_id) REFERENCES licenses(id) ON DELETE CASCADE,
  CONSTRAINT fk_le_entitlement FOREIGN KEY (entitlement_id) REFERENCES entitlements(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 10. machines
CREATE TABLE IF NOT EXISTS machines (
  id                VARCHAR(64) NOT NULL PRIMARY KEY,
  license_id        VARCHAR(64) NOT NULL,
  product_id        VARCHAR(64) NOT NULL,
  policy_id         VARCHAR(64) NOT NULL,
  fingerprint_hash  CHAR(64) NOT NULL,
  name              VARCHAR(255) NULL,
  platform          VARCHAR(64) NULL,
  os_info           VARCHAR(255) NULL,
  ip_address        VARCHAR(45) NULL,
  cores             INT NULL,
  memory_bytes      BIGINT NULL,
  disk_bytes        BIGINT NULL,
  is_vm             TINYINT(1) NOT NULL DEFAULT 0,
  conditions_json   JSON NULL,
  meta_json         JSON NULL,
  status            VARCHAR(16) NOT NULL DEFAULT 'active',
  last_heartbeat_at DATETIME(3) NULL,
  heartbeat_dead_at DATETIME(3) NULL,
  activated_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  last_seen_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  deactivated_at    DATETIME(3) NULL,
  UNIQUE KEY uq_machines_license_fp (license_id, fingerprint_hash),
  INDEX idx_machines_license_status (license_id, status),
  INDEX idx_machines_policy_fp (policy_id, fingerprint_hash),
  INDEX idx_machines_product_fp (product_id, fingerprint_hash),
  INDEX idx_machines_fp (fingerprint_hash),
  CONSTRAINT fk_machines_license FOREIGN KEY (license_id) REFERENCES licenses(id) ON DELETE CASCADE,
  CONSTRAINT fk_machines_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE,
  CONSTRAINT fk_machines_policy FOREIGN KEY (policy_id) REFERENCES policies(id) ON DELETE RESTRICT,
  CHECK (status IN ('active', 'dead', 'deactivated', 'revoked'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 11. machine_components
CREATE TABLE IF NOT EXISTS machine_components (
  id             VARCHAR(64) NOT NULL PRIMARY KEY,
  machine_id     VARCHAR(64) NOT NULL,
  license_id     VARCHAR(64) NOT NULL,
  product_id     VARCHAR(64) NOT NULL,
  policy_id      VARCHAR(64) NOT NULL,
  component_type VARCHAR(32) NOT NULL,
  component_hash CHAR(64) NOT NULL,
  created_at     DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  UNIQUE KEY uq_mc_machine_type (machine_id, component_type),
  INDEX idx_mc_license (license_id),
  INDEX idx_mc_policy_hash (policy_id, component_hash),
  INDEX idx_mc_product_hash (product_id, component_hash),
  CONSTRAINT fk_mc_machine FOREIGN KEY (machine_id) REFERENCES machines(id) ON DELETE CASCADE,
  CONSTRAINT fk_mc_license FOREIGN KEY (license_id) REFERENCES licenses(id) ON DELETE CASCADE,
  CONSTRAINT fk_mc_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE,
  CONSTRAINT fk_mc_policy FOREIGN KEY (policy_id) REFERENCES policies(id) ON DELETE RESTRICT,
  CHECK (component_type IN ('cpu_id', 'motherboard', 'disk', 'os_machine_id', 'mac', 'custom'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 12. leases
CREATE TABLE IF NOT EXISTS leases (
  id                VARCHAR(64) NOT NULL PRIMARY KEY,
  token_hash        CHAR(64) NOT NULL,
  license_id        VARCHAR(64) NOT NULL,
  machine_id        VARCHAR(64) NULL,
  product_id        VARCHAR(64) NOT NULL,
  user_id           VARCHAR(64) NULL,
  instance_id       VARCHAR(128) NULL,
  session_type      VARCHAR(32) NOT NULL DEFAULT 'client_http',
  client_ip         VARCHAR(45) NULL,
  client_version    VARCHAR(64) NULL,
  last_seq          BIGINT NOT NULL DEFAULT 0,
  epoch_at_issue    BIGINT NOT NULL DEFAULT 1,
  is_borrowed       TINYINT(1) NOT NULL DEFAULT 0,
  status            VARCHAR(16) NOT NULL DEFAULT 'active',
  issued_at         DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  expires_at        DATETIME(3) NOT NULL,
  last_heartbeat_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  dead_at           DATETIME(3) NULL,
  revoked_at        DATETIME(3) NULL,
  revoke_reason     TEXT NULL,
  UNIQUE KEY uq_leases_token_hash (token_hash),
  INDEX idx_leases_license_status_expires (license_id, status, expires_at),
  INDEX idx_leases_status_expires (status, expires_at),
  INDEX idx_leases_machine_status (machine_id, status),
  INDEX idx_leases_user_status (user_id, status),
  CONSTRAINT fk_leases_license FOREIGN KEY (license_id) REFERENCES licenses(id) ON DELETE CASCADE,
  CONSTRAINT fk_leases_machine FOREIGN KEY (machine_id) REFERENCES machines(id) ON DELETE CASCADE,
  CONSTRAINT fk_leases_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE,
  CONSTRAINT fk_leases_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
  CHECK (session_type IN ('client_http', 'client_tls', 'borrow', 'portal')),
  CHECK (status IN ('active', 'expired', 'dead', 'released', 'revoked'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 13. admin_sessions
CREATE TABLE IF NOT EXISTS admin_sessions (
  id               VARCHAR(64) NOT NULL PRIMARY KEY,
  token_hash       CHAR(64) NOT NULL,
  csrf_token_hash  CHAR(64) NOT NULL,
  user_id          VARCHAR(64) NOT NULL,
  token_version    INT NOT NULL DEFAULT 1,
  client_ip        VARCHAR(45) NULL,
  user_agent       VARCHAR(512) NULL,
  totp_verified    TINYINT(1) NOT NULL DEFAULT 0,
  issued_at        DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  expires_at       DATETIME(3) NOT NULL,
  last_activity_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  revoked_at       DATETIME(3) NULL,
  UNIQUE KEY uq_admin_sessions_token_hash (token_hash),
  INDEX idx_admin_sessions_user (user_id, revoked_at),
  INDEX idx_admin_sessions_expires (expires_at),
  CONSTRAINT fk_admin_sessions_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 14. api_keys
CREATE TABLE IF NOT EXISTS api_keys (
  id               VARCHAR(64) NOT NULL PRIMARY KEY,
  public_id        VARCHAR(32) NOT NULL,
  key_hash         CHAR(64) NOT NULL,
  environment      VARCHAR(16) NOT NULL,
  name             VARCHAR(255) NOT NULL,
  scopes_json      JSON NOT NULL,
  product_ids_json JSON NULL,
  allowed_ips_json JSON NULL,
  created_by       VARCHAR(64) NULL,
  expires_at       DATETIME(3) NULL,
  last_used_at     DATETIME(3) NULL,
  revoked_at       DATETIME(3) NULL,
  created_at       DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  UNIQUE KEY uq_api_keys_public_id (public_id),
  UNIQUE KEY uq_api_keys_key_hash (key_hash),
  INDEX idx_api_keys_revoked (revoked_at, expires_at),
  CONSTRAINT fk_api_keys_created_by FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL,
  CHECK (environment IN ('live', 'test'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 15. files (STORED generated column enforces partial unique active (product_id, fileid))
CREATE TABLE IF NOT EXISTS files (
  id                   VARCHAR(64) NOT NULL PRIMARY KEY,
  product_id           VARCHAR(64) NOT NULL,
  fileid               VARCHAR(128) NOT NULL,
  filename             VARCHAR(255) NOT NULL,
  storage_name         VARCHAR(64) NOT NULL,
  mime_type            VARCHAR(128) NOT NULL DEFAULT 'application/octet-stream',
  description          TEXT NULL,
  version              VARCHAR(64) NULL,
  file_size            BIGINT NOT NULL,
  sha256_hash          CHAR(64) NOT NULL,
  dek_wrapped          TEXT NOT NULL,
  iv_hex               VARCHAR(32) NOT NULL,
  auth_tag_hex         VARCHAR(32) NOT NULL,
  required_entitlement VARCHAR(100) NULL,
  is_active            TINYINT(1) NOT NULL DEFAULT 1,
  active_fileid        VARCHAR(128) GENERATED ALWAYS AS (IF(is_active = 1, fileid, NULL)) STORED,
  download_count       BIGINT NOT NULL DEFAULT 0,
  uploaded_by          VARCHAR(64) NULL,
  created_at           DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at           DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  UNIQUE KEY uq_files_storage_name (storage_name),
  UNIQUE KEY uq_files_active_fileid (product_id, active_fileid),
  INDEX idx_files_product_active (product_id, is_active, created_at),
  CONSTRAINT fk_files_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE,
  CONSTRAINT fk_files_uploaded_by FOREIGN KEY (uploaded_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 16. file_roles
CREATE TABLE IF NOT EXISTS file_roles (
  file_id VARCHAR(64) NOT NULL,
  role    VARCHAR(32) NOT NULL,
  PRIMARY KEY (file_id, role),
  INDEX idx_file_roles_role (role, file_id),
  CONSTRAINT fk_file_roles_file FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE CASCADE,
  CHECK (role IN ('super_admin', 'admin', 'reseller', 'support', 'auditor', 'user'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 17. download_tickets
CREATE TABLE IF NOT EXISTS download_tickets (
  id         VARCHAR(64) NOT NULL PRIMARY KEY,
  token_hash CHAR(64) NOT NULL,
  file_id    VARCHAR(64) NOT NULL,
  lease_id   VARCHAR(64) NOT NULL,
  license_id VARCHAR(64) NOT NULL,
  expires_at DATETIME(3) NOT NULL,
  used_at    DATETIME(3) NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  UNIQUE KEY uq_download_tickets_token_hash (token_hash),
  INDEX idx_download_tickets_expires (expires_at, used_at),
  CONSTRAINT fk_dt_file FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE CASCADE,
  CONSTRAINT fk_dt_lease FOREIGN KEY (lease_id) REFERENCES leases(id) ON DELETE CASCADE,
  CONSTRAINT fk_dt_license FOREIGN KEY (license_id) REFERENCES licenses(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 18. download_logs
CREATE TABLE IF NOT EXISTS download_logs (
  id            VARCHAR(64) NOT NULL PRIMARY KEY,
  file_id       VARCHAR(64) NOT NULL,
  license_id    VARCHAR(64) NULL,
  user_id       VARCHAR(64) NULL,
  lease_id      VARCHAR(64) NULL,
  client_ip     VARCHAR(45) NULL,
  file_size     BIGINT NOT NULL DEFAULT 0,
  bytes_sent    BIGINT NOT NULL DEFAULT 0,
  status        VARCHAR(16) NOT NULL DEFAULT 'started',
  error_message TEXT NULL,
  started_at    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  completed_at  DATETIME(3) NULL,
  INDEX idx_download_logs_file_started (file_id, started_at),
  INDEX idx_download_logs_status_started (status, started_at),
  INDEX idx_download_logs_license (license_id, started_at),
  CONSTRAINT fk_dl_file FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE CASCADE,
  CONSTRAINT fk_dl_license FOREIGN KEY (license_id) REFERENCES licenses(id) ON DELETE SET NULL,
  CONSTRAINT fk_dl_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
  CHECK (status IN ('started', 'completed', 'failed', 'cancelled'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 19. runtime_variables
CREATE TABLE IF NOT EXISTS runtime_variables (
  id                   VARCHAR(64) NOT NULL PRIMARY KEY,
  product_id           VARCHAR(64) NOT NULL,
  scope                VARCHAR(16) NOT NULL,
  scope_id             VARCHAR(64) NOT NULL,
  var_key              VARCHAR(128) NOT NULL,
  var_value_enc        TEXT NOT NULL,
  is_secret            TINYINT(1) NOT NULL DEFAULT 0,
  required_entitlement VARCHAR(100) NULL,
  updated_by           VARCHAR(64) NULL,
  created_at           DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at           DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  UNIQUE KEY uq_runtime_vars_key (product_id, scope, scope_id, var_key),
  INDEX idx_runtime_vars_lookup (product_id, scope, scope_id),
  CONSTRAINT fk_rv_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE,
  CONSTRAINT fk_rv_updated_by FOREIGN KEY (updated_by) REFERENCES users(id) ON DELETE SET NULL,
  CHECK (scope IN ('product', 'policy', 'license', 'user'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 20. blacklists
CREATE TABLE IF NOT EXISTS blacklists (
  id         VARCHAR(64) NOT NULL PRIMARY KEY,
  product_id VARCHAR(64) NULL,
  type       VARCHAR(32) NOT NULL,
  value      VARCHAR(512) NOT NULL,
  value_hash CHAR(64) NOT NULL,
  reason     TEXT NULL,
  expires_at DATETIME(3) NULL,
  created_by VARCHAR(64) NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  INDEX idx_blacklists_lookup (type, value_hash, product_id),
  INDEX idx_blacklists_product_expires (product_id, expires_at),
  CONSTRAINT fk_bl_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE,
  CONSTRAINT fk_bl_created_by FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL,
  CHECK (type IN ('ip', 'cidr', 'asn', 'hwid', 'component_hash', 'user_id', 'email_hash', 'key_prefix', 'username'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 21. anomaly_alerts
CREATE TABLE IF NOT EXISTS anomaly_alerts (
  id           VARCHAR(64) NOT NULL PRIMARY KEY,
  product_id   VARCHAR(64) NULL,
  license_id   VARCHAR(64) NULL,
  rule         VARCHAR(32) NOT NULL,
  severity     VARCHAR(16) NOT NULL,
  action_taken VARCHAR(32) NOT NULL,
  client_ip    VARCHAR(45) NULL,
  details_json JSON NULL,
  resolved_at  DATETIME(3) NULL,
  resolved_by  VARCHAR(64) NULL,
  created_at   DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  INDEX idx_anomalies_resolved_created (resolved_at, created_at),
  INDEX idx_anomalies_product_severity (product_id, severity, created_at),
  INDEX idx_anomalies_license (license_id, created_at),
  CONSTRAINT fk_aa_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE,
  CONSTRAINT fk_aa_license FOREIGN KEY (license_id) REFERENCES licenses(id) ON DELETE SET NULL,
  CONSTRAINT fk_aa_resolved_by FOREIGN KEY (resolved_by) REFERENCES users(id) ON DELETE SET NULL,
  CHECK (rule IN ('IP_HOPPING', 'KEY_SHARING_SUSPECTED', 'BRUTE_FORCE_BURST', 'REPLAY_SPIKE', 'GEO_ASN_JUMP')),
  CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  CHECK (action_taken IN ('LOG_ONLY', 'FLAG_ALERT', 'AUTO_SUSPEND', 'AUTO_BAN'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 22. webhooks
CREATE TABLE IF NOT EXISTS webhooks (
  id                  VARCHAR(64) NOT NULL PRIMARY KEY,
  product_id          VARCHAR(64) NULL,
  name                VARCHAR(255) NOT NULL,
  mode                VARCHAR(32) NOT NULL DEFAULT 'outbound_event',
  url                 VARCHAR(2048) NOT NULL,
  secret_enc          TEXT NOT NULL,
  prev_secret_enc     TEXT NULL,
  secret_rotate_until DATETIME(3) NULL,
  events_json         JSON NOT NULL,
  headers_enc         TEXT NULL,
  is_active           TINYINT(1) NOT NULL DEFAULT 1,
  failure_count       INT NOT NULL DEFAULT 0,
  last_status_code    INT NULL,
  last_triggered_at   DATETIME(3) NULL,
  created_by          VARCHAR(64) NULL,
  created_at          DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at          DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  INDEX idx_webhooks_active_mode (is_active, mode, product_id),
  CONSTRAINT fk_wh_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE,
  CONSTRAINT fk_wh_created_by FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL,
  CHECK (mode IN ('outbound_event', 'client_proxy'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 23. webhook_deliveries
CREATE TABLE IF NOT EXISTS webhook_deliveries (
  id               VARCHAR(64) NOT NULL PRIMARY KEY,
  message_id       VARCHAR(64) NOT NULL,
  webhook_id       VARCHAR(64) NOT NULL,
  event_type       VARCHAR(128) NOT NULL,
  payload_json     JSON NOT NULL,
  status           VARCHAR(16) NOT NULL DEFAULT 'pending',
  http_status      INT NULL,
  latency_ms       INT NULL,
  attempt          INT NOT NULL DEFAULT 0,
  max_attempts     INT NOT NULL DEFAULT 10,
  next_retry_at    DATETIME(3) NULL,
  error_message    TEXT NULL,
  response_snippet TEXT NULL,
  created_at       DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at       DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  INDEX idx_wh_deliv_poll (status, next_retry_at),
  INDEX idx_wh_deliv_webhook_created (webhook_id, created_at),
  CONSTRAINT fk_whd_webhook FOREIGN KEY (webhook_id) REFERENCES webhooks(id) ON DELETE CASCADE,
  CHECK (status IN ('pending', 'delivered', 'retrying', 'dead_letter', 'failed'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 24. audit_logs (strictly append-only; NO cascading foreign keys)
CREATE TABLE IF NOT EXISTS audit_logs (
  id            VARCHAR(64) NOT NULL PRIMARY KEY,
  sequence      BIGINT NOT NULL,
  timestamp     DATETIME(3) NOT NULL,
  actor_type    VARCHAR(16) NOT NULL,
  actor_id      VARCHAR(128) NOT NULL,
  action        VARCHAR(128) NOT NULL,
  resource_type VARCHAR(64) NOT NULL,
  resource_id   VARCHAR(128) NOT NULL,
  product_id    VARCHAR(64) NULL,
  severity      VARCHAR(16) NOT NULL DEFAULT 'low',
  client_ip     VARCHAR(45) NULL,
  user_agent    VARCHAR(512) NULL,
  metadata_json JSON NULL,
  prev_hash     CHAR(64) NOT NULL,
  entry_hash    CHAR(64) NOT NULL,
  UNIQUE KEY uq_audit_logs_sequence (sequence),
  INDEX idx_audit_logs_ts (timestamp),
  INDEX idx_audit_logs_action_ts (action, timestamp),
  INDEX idx_audit_logs_severity_ts (severity, timestamp),
  INDEX idx_audit_logs_product_ts (product_id, timestamp),
  INDEX idx_audit_logs_resource (resource_type, resource_id),
  CHECK (actor_type IN ('admin', 'api_key', 'client', 'system')),
  CHECK (severity IN ('low', 'medium', 'high', 'critical'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

DROP TRIGGER IF EXISTS trg_audit_logs_no_update;
DROP TRIGGER IF EXISTS trg_audit_logs_no_delete;

DELIMITER $$
CREATE TRIGGER trg_audit_logs_no_update
BEFORE UPDATE ON audit_logs
FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_logs is append-only and immutable';
END$$

CREATE TRIGGER trg_audit_logs_no_delete
BEFORE DELETE ON audit_logs
FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_logs is append-only and immutable';
END$$
DELIMITER ;

-- 25. audit_checkpoints
CREATE TABLE IF NOT EXISTS audit_checkpoints (
  id             VARCHAR(64) NOT NULL PRIMARY KEY,
  up_to_sequence BIGINT NOT NULL,
  head_hash      CHAR(64) NOT NULL,
  kid            VARCHAR(64) NOT NULL,
  signature      VARCHAR(128) NOT NULL,
  created_at     DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  UNIQUE KEY uq_audit_checkpoints_seq (up_to_sequence)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 26. license_history
CREATE TABLE IF NOT EXISTS license_history (
  id             VARCHAR(64) NOT NULL PRIMARY KEY,
  license_id     VARCHAR(64) NOT NULL,
  action         VARCHAR(64) NOT NULL,
  old_state_json JSON NULL,
  new_state_json JSON NULL,
  actor_user_id  VARCHAR(64) NULL,
  reason         TEXT NULL,
  created_at     DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  INDEX idx_license_history_lic_created (license_id, created_at),
  CONSTRAINT fk_lh_license FOREIGN KEY (license_id) REFERENCES licenses(id) ON DELETE CASCADE,
  CONSTRAINT fk_lh_actor FOREIGN KEY (actor_user_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 27. validation_logs
CREATE TABLE IF NOT EXISTS validation_logs (
  id               VARCHAR(64) NOT NULL PRIMARY KEY,
  product_id       VARCHAR(64) NULL,
  license_id       VARCHAR(64) NULL,
  key_prefix       VARCHAR(24) NULL,
  endpoint         VARCHAR(128) NOT NULL,
  code             VARCHAR(64) NOT NULL,
  valid            TINYINT(1) NOT NULL,
  client_ip        VARCHAR(45) NULL,
  fingerprint_hash CHAR(64) NULL,
  client_version   VARCHAR(64) NULL,
  latency_ms       DOUBLE NOT NULL DEFAULT 0,
  created_at       DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  INDEX idx_validation_logs_created (created_at),
  INDEX idx_validation_logs_product_created (product_id, created_at),
  INDEX idx_validation_logs_code_created (code, created_at),
  INDEX idx_validation_logs_license_created (license_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 28. nonces
CREATE TABLE IF NOT EXISTS nonces (
  nonce_hash CHAR(64) NOT NULL PRIMARY KEY,
  purpose    VARCHAR(32) NOT NULL,
  expires_at DATETIME(3) NOT NULL,
  INDEX idx_nonces_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 29. system_settings (NEVER stores secrets)
CREATE TABLE IF NOT EXISTS system_settings (
  setting_key   VARCHAR(128) NOT NULL PRIMARY KEY,
  setting_value TEXT NOT NULL,
  setting_type  VARCHAR(16) NOT NULL DEFAULT 'string',
  description   TEXT NULL,
  updated_by    VARCHAR(64) NULL,
  updated_at    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  CONSTRAINT fk_ss_updated_by FOREIGN KEY (updated_by) REFERENCES users(id) ON DELETE SET NULL,
  CHECK (setting_type IN ('string', 'number', 'boolean', 'json'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
