import type Database from 'better-sqlite3';
import { sha256Hex } from '../../crypto/hmac.js';
import { MigrationChecksumMismatchError } from '../../errors.js';
import { runImmediateTransaction } from '../connection.js';
import { INITIAL_SCHEMA_SQL } from './001_initial.js';

export interface MigrationDefinition {
  readonly version: number;
  readonly name: string;
  readonly sql: string;
}

export interface MigrationResult {
  applied: number[];
  currentVersion: number;
}

export interface AppliedMigrationRecord {
  version: number;
  name: string;
  checksum: string;
  appliedAt: string;
}

export const MIGRATIONS: readonly MigrationDefinition[] = Object.freeze([
  Object.freeze({
    version: 1,
    name: '001_initial',
    sql: INITIAL_SCHEMA_SQL,
  }),
]);

const CREATE_MIGRATIONS_TABLE_SQL = `
CREATE TABLE IF NOT EXISTS schema_migrations (
  version    INTEGER PRIMARY KEY,
  name       TEXT NOT NULL,
  checksum   TEXT NOT NULL,
  applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
`;

export function runMigrations(
  db: Database.Database,
  migrations: readonly MigrationDefinition[] = MIGRATIONS,
): MigrationResult {
  db.exec(CREATE_MIGRATIONS_TABLE_SQL);

  const sorted = [...migrations].sort((a, b) => a.version - b.version);

  return runImmediateTransaction(db, () => {
    const existingRows = db
      .prepare('SELECT version, name, checksum, applied_at FROM schema_migrations ORDER BY version ASC')
      .all() as Array<{ version: number; name: string; checksum: string; applied_at: string }>;

    const existingMap = new Map(existingRows.map((r) => [r.version, r]));
    const applied: number[] = [];

    const insertStmt = db.prepare(
      'INSERT INTO schema_migrations (version, name, checksum) VALUES (?, ?, ?)',
    );

    for (const mig of sorted) {
      const checksum = sha256Hex(mig.sql);
      const existing = existingMap.get(mig.version);
      if (existing) {
        if (existing.checksum !== checksum) {
          throw new MigrationChecksumMismatchError(
            mig.version,
            mig.name,
            existing.checksum,
            checksum,
          );
        }
        continue;
      }

      db.exec(mig.sql);
      insertStmt.run(mig.version, mig.name, checksum);
      applied.push(mig.version);
    }

    const currentVersion =
      sorted.length > 0 ? sorted[sorted.length - 1].version : 0;

    return { applied, currentVersion };
  });
}

export function getAppliedMigrations(db: Database.Database): AppliedMigrationRecord[] {
  db.exec(CREATE_MIGRATIONS_TABLE_SQL);
  const rows = db
    .prepare('SELECT version, name, checksum, applied_at FROM schema_migrations ORDER BY version ASC')
    .all() as Array<{ version: number; name: string; checksum: string; applied_at: string }>;

  return rows.map((r) => ({
    version: r.version,
    name: r.name,
    checksum: r.checksum,
    appliedAt: r.applied_at,
  }));
}
