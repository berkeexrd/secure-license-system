import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import Database from 'better-sqlite3';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildAllowlistedUpdate,
  closeDatabase,
  CoreError,
  FILE_SORT_COLUMNS,
  FILE_UPDATE_COLUMNS,
  getAppliedMigrations,
  MigrationChecksumMismatchError,
  normalizePagination,
  openDatabase,
  resolveOrderBy,
  runMigrations,
  USER_UPDATE_COLUMNS,
} from '../src/index.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');

const EXPECTED_29_TABLES = [
  'admin_sessions',
  'anomaly_alerts',
  'api_keys',
  'audit_checkpoints',
  'audit_logs',
  'blacklists',
  'download_logs',
  'download_tickets',
  'entitlements',
  'epochs',
  'file_roles',
  'files',
  'leases',
  'license_entitlements',
  'license_history',
  'licenses',
  'machine_components',
  'machines',
  'nonces',
  'policies',
  'policy_entitlements',
  'products',
  'runtime_variables',
  'signing_keys',
  'system_settings',
  'users',
  'validation_logs',
  'webhook_deliveries',
  'webhooks',
].sort();

describe('SQLite WAL engine, migrations, multi-dialect DDL parity & SQL allowlists', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const d of tempDirs.splice(0)) {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });

  it('applies all 7 SQLite WAL pragmas, creates 29 domain tables, enforces checksums, and matches database/schema.sqlite.sql', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-db-test-'));
    tempDirs.push(dir);
    const dbPath = path.join(dir, 'wal.db');

    const db = openDatabase(dbPath);
    try {
      expect(db.pragma('journal_mode', { simple: true })).toBe('wal');
      expect(db.pragma('foreign_keys', { simple: true })).toBe(1);
      expect(db.pragma('cache_size', { simple: true })).toBe(-64000);
      expect(db.pragma('temp_store', { simple: true })).toBe(2); // MEMORY
      expect(db.pragma('busy_timeout', { simple: true })).toBe(5000);

      const tables = (
        db
          .prepare(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC",
          )
          .all() as Array<{ name: string }>
      ).map((r) => r.name);

      expect(tables.filter((t) => t !== 'schema_migrations')).toEqual(EXPECTED_29_TABLES);
      expect(tables).toContain('schema_migrations');

      const triggers = (
        db
          .prepare("SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name ASC")
          .all() as Array<{ name: string }>
      ).map((r) => r.name);
      expect(triggers).toEqual(['trg_audit_logs_no_delete', 'trg_audit_logs_no_update']);

      // Idempotent second runMigrations()
      const second = runMigrations(db);
      expect(second.applied).toEqual([]);
      expect(second.currentVersion).toBe(1);
      expect(getAppliedMigrations(db)).toHaveLength(1);

      // Checksum drift throws MigrationChecksumMismatchError
      expect(() =>
        runMigrations(db, [{ version: 1, name: '001_initial', sql: 'SELECT 1;' }]),
      ).toThrow(MigrationChecksumMismatchError);

      // Parity test against database/schema.sqlite.sql
      const sqliteFileSql = fs.readFileSync(
        path.join(REPO_ROOT, 'database', 'schema.sqlite.sql'),
        'utf8',
      );
      const parityDb = new Database(':memory:');
      try {
        parityDb.exec(sqliteFileSql);
        const parityTables = (
          parityDb
            .prepare(
              "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC",
            )
            .all() as Array<{ name: string }>
        ).map((r) => r.name);
        expect(parityTables).toEqual(EXPECTED_29_TABLES);

        const parityTriggers = (
          parityDb
            .prepare("SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name ASC")
            .all() as Array<{ name: string }>
        ).map((r) => r.name);
        expect(parityTriggers).toEqual(triggers);

        const migIndexes = (
          db
            .prepare(
              "SELECT name FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC",
            )
            .all() as Array<{ name: string }>
        ).map((r) => r.name);
        const parityIndexes = (
          parityDb
            .prepare(
              "SELECT name FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC",
            )
            .all() as Array<{ name: string }>
        ).map((r) => r.name);
        expect(parityIndexes).toEqual(migIndexes);
      } finally {
        parityDb.close();
      }
    } finally {
      closeDatabase(db);
    }
  });

  it('validates MySQL 8 schema.sql, PostgreSQL 16 schema.postgres.sql, and safe database/seed.sql', () => {
    const mysqlSql = fs.readFileSync(path.join(REPO_ROOT, 'database', 'schema.sql'), 'utf8');
    const pgSql = fs.readFileSync(path.join(REPO_ROOT, 'database', 'schema.postgres.sql'), 'utf8');
    const seedSql = fs.readFileSync(path.join(REPO_ROOT, 'database', 'seed.sql'), 'utf8');

    for (const tbl of EXPECTED_29_TABLES) {
      expect(mysqlSql).toMatch(new RegExp(`CREATE TABLE IF NOT EXISTS ${tbl}\\b`));
      expect(pgSql).toMatch(new RegExp(`CREATE TABLE IF NOT EXISTS ${tbl}\\b`));
    }

    // MySQL 8 invariants
    expect(mysqlSql).toContain('GENERATED ALWAYS AS (IF(is_active = 1, fileid, NULL)) STORED');
    expect(mysqlSql).toContain('DATETIME(3)');
    expect(mysqlSql).toContain("SIGNAL SQLSTATE '45000'");
    expect(mysqlSql).not.toMatch(/SET\s+GLOBAL\s+event_scheduler/i);
    expect(mysqlSql).not.toMatch(/INDEX\s+idx_allowed_roles/i);

    // PostgreSQL 16 invariants
    expect(pgSql).toContain('TIMESTAMPTZ');
    expect(pgSql).toContain('JSONB');
    expect(pgSql).toContain('WHERE is_active = TRUE');
    expect(pgSql).toContain('BEFORE UPDATE OR DELETE ON audit_logs');
    expect(pgSql).toContain('BEFORE TRUNCATE ON audit_logs');

    // Safe seed.sql invariants (zero plaintext secrets or expired dates)
    expect(seedSql).toContain('npm run seed');
    expect(seedSql).not.toContain('token_secret');
    expect(seedSql).not.toContain('your-secret-key');
    expect(seedSql).not.toContain('active_session_admin');
    expect(seedSql).not.toContain('2024-12-31');
  });

  it('defeats SQLi ORDER BY, prototype pollution, dynamic UPDATE mass-assignment, and negative pagination', () => {
    expect(resolveOrderBy(FILE_SORT_COLUMNS, 'createdAt', 'asc', 'createdAt').sql).toBe(
      'created_at ASC',
    );

    // SQLi & prototype pollution rejected
    for (const malicious of [
      'id; DROP TABLE files--',
      '1 UNION SELECT * FROM users',
      '__proto__',
      'constructor',
      'toString',
    ]) {
      expect(() => resolveOrderBy(FILE_SORT_COLUMNS, malicious, 'DESC', 'createdAt', 'DESC', true)).toThrow(
        CoreError,
      );
      expect(
        resolveOrderBy(FILE_SORT_COLUMNS, malicious, 'DESC', 'createdAt', 'DESC', false).sql,
      ).toBe('created_at DESC');
    }

    // Mass-assignment columns stripped completely
    const patch = {
      filename: 'app.zip',
      dek_wrapped: 'injected',
      storage_name: '../../etc/passwd',
      password_hash: 'injected',
      role: 'super_admin',
    } as Record<string, unknown>;

    const builtFile = buildAllowlistedUpdate(FILE_UPDATE_COLUMNS, patch);
    expect(builtFile.setClauses).toEqual(['filename = ?']);
    expect(builtFile.values).toEqual(['app.zip']);

    const builtUser = buildAllowlistedUpdate(USER_UPDATE_COLUMNS, {
      username: 'alice',
      password_hash: 'hacked',
      token_version: 999,
    } as Record<string, unknown>);
    expect(builtUser.setClauses).toEqual(['username = ?']);
    expect(builtUser.values).toEqual(['alice']);

    // Empty patch safe
    expect(buildAllowlistedUpdate(FILE_UPDATE_COLUMNS, {}).setClauses).toEqual([]);

    // Negative / huge pagination normalized safely
    expect(normalizePagination({ page: -5, limit: -10 })).toEqual({
      page: 1,
      limit: 25,
      offset: 0,
    });
    expect(normalizePagination({ page: 3, limit: 99999 }, { maxLimit: 100 })).toEqual({
      page: 3,
      limit: 100,
      offset: 200,
    });
  });
});
