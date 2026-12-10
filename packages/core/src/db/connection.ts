import fs from 'node:fs';
import path from 'node:path';
import Database from 'better-sqlite3';
import { CoreError } from '../errors.js';
import { runMigrations } from './migrations/index.js';

export type { Database };

export interface OpenDatabaseOptions {
  readonly?: boolean;
  autoMigrate?: boolean; // default: true (unless readonly)
  busyTimeoutMs?: number; // default: 5000
}

/**
 * Compile-time guard preventing accidental async callbacks inside better-sqlite3 transactions.
 */
export type SyncTransactionReturn<T> = T extends Promise<unknown> ? never : T;

export function applySqlitePragmas(
  db: Database.Database,
  options: { readonly?: boolean; busyTimeoutMs?: number } = {},
): void {
  const busyTimeoutMs = options.busyTimeoutMs ?? 5000;
  if (!options.readonly) {
    db.pragma('journal_mode = WAL');
    db.pragma('synchronous = NORMAL');
  }
  db.pragma('foreign_keys = ON');
  db.pragma('cache_size = -64000');
  db.pragma('temp_store = MEMORY');
  db.pragma('mmap_size = 268435456');
  db.pragma(`busy_timeout = ${busyTimeoutMs}`);

  const fkEnabled = db.pragma('foreign_keys', { simple: true });
  if (fkEnabled !== 1) {
    throw new CoreError('INTERNAL_ERROR', 'Failed to enable SQLite foreign_keys pragma', 500);
  }
}

export function openDatabase(
  dbPath: string,
  options: OpenDatabaseOptions = {},
): Database.Database {
  const isMemory = dbPath === ':memory:';
  if (!isMemory && !options.readonly) {
    fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
  }

  const db = new Database(dbPath, {
    readonly: options.readonly ?? false,
  });

  try {
    applySqlitePragmas(db, {
      readonly: options.readonly,
      busyTimeoutMs: options.busyTimeoutMs,
    });

    const autoMigrate = options.autoMigrate ?? !options.readonly;
    if (autoMigrate && !options.readonly) {
      runMigrations(db);
    }
    return db;
  } catch (err) {
    try {
      db.close();
    } catch {
      // ignore close error on init failure
    }
    throw err;
  }
}

export function closeDatabase(db: Database.Database): void {
  if (!db.open) return;
  if (!db.memory && !db.readonly) {
    try {
      db.pragma('wal_checkpoint(PASSIVE)');
    } catch {
      // best effort checkpoint on shutdown
    }
  }
  db.close();
}

/**
 * Runs a strictly synchronous callback inside `BEGIN IMMEDIATE` (or a nested `SAVEPOINT`
 * when already inside an active transaction). Rejects Promises at runtime as defense-in-depth.
 */
export function runImmediateTransaction<T>(
  db: Database.Database,
  fn: () => SyncTransactionReturn<T>,
): T {
  const checkedFn = (): T => {
    const result = fn() as unknown;
    if (
      result !== null &&
      typeof result === 'object' &&
      typeof (result as { then?: unknown }).then === 'function'
    ) {
      throw new TypeError(
        'runImmediateTransaction callback MUST be synchronous and cannot return a Promise',
      );
    }
    return result as T;
  };

  if (db.inTransaction) {
    return db.transaction(checkedFn)();
  }
  return db.transaction(checkedFn).immediate();
}

/**
 * Per-connection prepared statement cache keyed by exact SQL string.
 */
export class StatementCache {
  private readonly db: Database.Database;
  private readonly cache = new Map<string, Database.Statement>();

  constructor(db: Database.Database) {
    this.db = db;
  }

  get(sql: string): Database.Statement {
    let stmt = this.cache.get(sql);
    if (!stmt) {
      stmt = this.db.prepare(sql);
      this.cache.set(sql, stmt);
    }
    return stmt;
  }

  clear(): void {
    this.cache.clear();
  }

  get size(): number {
    return this.cache.size;
  }
}

/**
 * Resolves an optional actor ID to a valid `users.id` for nullable FK columns
 * (`created_by`, `updated_by`, `actor_user_id`, `uploaded_by`, `resolved_by`).
 * System or API-key actors map safely to `null` for `REFERENCES users(id)` while
 * remaining recorded verbatim in `audit_logs.actor_id`.
 */
export function resolveNullableUserId(
  db: Database.Database,
  candidateId: string | null | undefined,
): string | null {
  if (!candidateId) return null;
  const row = db.prepare('SELECT 1 AS ok FROM users WHERE id = ?').get(candidateId) as
    | { ok: number }
    | undefined;
  return row ? candidateId : null;
}
