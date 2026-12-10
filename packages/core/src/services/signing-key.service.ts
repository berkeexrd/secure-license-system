import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import {
  buildJwks,
  ed25519PublicKeyFromRaw,
  ed25519Sign,
  ed25519Verify,
  generateEd25519KeyPair,
  isSigningKeyExpiredRetiring,
  type JwksDocument,
  unwrapEd25519PrivateKey,
  wrapEd25519PrivateKey,
} from '../crypto/ed25519.js';
import { runImmediateTransaction } from '../db/connection.js';
import { CoreError } from '../errors.js';
import type { RevocationBus } from '../events/revocation-bus.js';
import { addSecondsIso, nowIso } from '../time.js';
import type { SigningKeyPublicDto, SigningKeyStatus } from '../types/domain.js';
import type { AuditLogService, AuditSignerDelegate } from './audit-log.service.js';
import type { EpochService } from './epoch.service.js';
import type { WebhookService } from './webhook.service.js';

export interface LoadedSigningKey {
  id: string;
  kid: string;
  status: SigningKeyStatus;
  publicKeyB64Url: string;
  publicKey: crypto.KeyObject;
  privateKey: crypto.KeyObject;
  notBefore: string | null;
  expiresAt: string | null;
  createdAt: string;
}

interface SigningKeyRow {
  id: string;
  kid: string;
  algorithm: 'ed25519';
  public_key_b64url: string;
  private_key_enc: string;
  status: SigningKeyStatus;
  revoke_reason: string | null;
  not_before: string | null;
  expires_at: string | null;
  created_at: string;
}

function mapPublicDto(row: SigningKeyRow): SigningKeyPublicDto {
  return {
    id: row.id,
    kid: row.kid,
    algorithm: row.algorithm,
    publicKeyB64Url: row.public_key_b64url,
    status: row.status,
    revokeReason: row.revoke_reason,
    notBefore: row.not_before,
    expiresAt: row.expires_at,
    createdAt: row.created_at,
  };
}

export class SigningKeyService implements AuditSignerDelegate {
  private readonly db: Database.Database;
  private readonly masterKek: Buffer;
  private readonly epochs: EpochService;
  private readonly bus?: RevocationBus;
  private readonly auditLogs?: AuditLogService;
  private webhooks?: WebhookService;

  private readonly loadedKeys = new Map<string, LoadedSigningKey>();
  private activeKid: string | null = null;
  private unsubscribeBus: (() => void) | null = null;

  constructor(deps: {
    db: Database.Database;
    masterKek: Buffer;
    epochs: EpochService;
    bus?: RevocationBus;
    auditLogs?: AuditLogService;
    webhooks?: WebhookService;
  }) {
    this.db = deps.db;
    this.masterKek = deps.masterKek;
    this.epochs = deps.epochs;
    this.bus = deps.bus;
    this.auditLogs = deps.auditLogs;
    this.webhooks = deps.webhooks;
    if (deps.bus) {
      this.attachBus(deps.bus);
    }
  }

  setWebhooks(webhooks: WebhookService): void {
    this.webhooks = webhooks;
  }

  attachBus(bus: RevocationBus): void {
    if (this.unsubscribeBus) {
      this.unsubscribeBus();
    }
    this.unsubscribeBus = bus.onAny((event) => {
      if (event.type === 'SIGNING_KEY_ROTATED' || event.type === 'SIGNING_KEY_REVOKED') {
        this.loadedKeys.clear();
        this.activeKid = null;
        try {
          this.reloadFromDb();
        } catch {
          // Leave in-memory key cache empty so subsequent calls fail closed or retry cleanly
        }
      }
    });
  }

  close(): void {
    if (this.unsubscribeBus) {
      this.unsubscribeBus();
      this.unsubscribeBus = null;
    }
    this.loadedKeys.clear();
    this.activeKid = null;
  }

  private insertNewActiveKeyInTx(nowMs: number = Date.now()): SigningKeyRow {
    const kp = generateEd25519KeyPair();
    const id = crypto.randomUUID();
    const createdAt = nowIso(nowMs);
    let wrapped: string;
    try {
      wrapped = wrapEd25519PrivateKey(kp.privateKeyPkcs8Der, kp.kid, this.masterKek);
    } finally {
      kp.privateKeyPkcs8Der.fill(0);
    }

    this.db
      .prepare(
        `INSERT INTO signing_keys (
          id, kid, algorithm, public_key_b64url, private_key_enc, status, not_before, created_at
        ) VALUES (?, ?, 'ed25519', ?, ?, 'active', ?, ?)`,
      )
      .run(id, kp.kid, kp.publicKeyB64Url, wrapped, createdAt, createdAt);

    return {
      id,
      kid: kp.kid,
      algorithm: 'ed25519',
      public_key_b64url: kp.publicKeyB64Url,
      private_key_enc: wrapped,
      status: 'active',
      revoke_reason: null,
      not_before: createdAt,
      expires_at: null,
      created_at: createdAt,
    };
  }

  reloadFromDb(): void {
    const rows = this.db
      .prepare(
        `SELECT * FROM signing_keys
         WHERE status IN ('active', 'retiring')
         ORDER BY CASE status WHEN 'active' THEN 0 ELSE 1 END, created_at DESC`,
      )
      .all() as SigningKeyRow[];

    this.loadedKeys.clear();
    this.activeKid = null;

    for (const row of rows) {
      const privateKey = unwrapEd25519PrivateKey(row.private_key_enc, row.kid, this.masterKek);
      const publicKey = ed25519PublicKeyFromRaw(row.public_key_b64url);
      this.loadedKeys.set(row.kid, {
        id: row.id,
        kid: row.kid,
        status: row.status,
        publicKeyB64Url: row.public_key_b64url,
        publicKey,
        privateKey,
        notBefore: row.not_before,
        expiresAt: row.expires_at,
        createdAt: row.created_at,
      });
      if (row.status === 'active' && this.activeKid === null) {
        this.activeKid = row.kid;
      }
    }
  }

  bootstrapIfNeeded(): LoadedSigningKey {
    runImmediateTransaction(this.db, () => {
      const existingActive = this.db
        .prepare("SELECT id FROM signing_keys WHERE status = 'active' LIMIT 1")
        .get() as { id: string } | undefined;
      if (!existingActive) {
        this.insertNewActiveKeyInTx();
      }
    });
    this.reloadFromDb();
    return this.getActiveSigningKey();
  }

  getActiveSigningKey(preferredKid?: string | null): LoadedSigningKey {
    if (preferredKid) {
      const pref = this.loadedKeys.get(preferredKid);
      if (pref && pref.status === 'active') {
        return pref;
      }
    }
    if (this.activeKid) {
      const active = this.loadedKeys.get(this.activeKid);
      if (active) return active;
    }
    this.reloadFromDb();
    if (this.activeKid) {
      const active = this.loadedKeys.get(this.activeKid);
      if (active) return active;
    }
    throw new CoreError('INTERNAL_ERROR', 'No active Ed25519 signing key available', 503);
  }

  getVerificationKey(
    kid: string,
    opts?: { allowExpiredRetiring?: boolean; nowMs?: number },
  ): crypto.KeyObject | null {
    const nowMs = opts?.nowMs ?? Date.now();
    const allowExpiredRetiring = opts?.allowExpiredRetiring === true;

    const cached = this.loadedKeys.get(kid);
    if (cached && cached.status !== 'revoked') {
      if (
        !allowExpiredRetiring &&
        isSigningKeyExpiredRetiring(cached.status, cached.expiresAt, nowMs)
      ) {
        return null;
      }
      return cached.publicKey;
    }
    const row = this.db
      .prepare(
        "SELECT public_key_b64url, status, expires_at FROM signing_keys WHERE kid = ? AND status != 'revoked'",
      )
      .get(kid) as
      | { public_key_b64url: string; status: SigningKeyStatus; expires_at: string | null }
      | undefined;
    if (!row) return null;
    if (!allowExpiredRetiring && isSigningKeyExpiredRetiring(row.status, row.expires_at, nowMs)) {
      return null;
    }
    return ed25519PublicKeyFromRaw(row.public_key_b64url);
  }

  signBuffer(
    data: Buffer,
    preferredKid?: string | null,
  ): { kid: string; signature: Buffer; signatureB64: string } {
    const key = this.getActiveSigningKey(preferredKid);
    const signature = ed25519Sign(data, key.privateKey);
    return {
      kid: key.kid,
      signature,
      signatureB64: signature.toString('base64'),
    };
  }

  verifyBuffer(
    kid: string,
    data: Buffer,
    signature: Buffer,
    opts?: { allowExpiredRetiring?: boolean; nowMs?: number },
  ): boolean {
    const pub = this.getVerificationKey(kid, opts);
    if (!pub) return false;
    return ed25519Verify(data, signature, pub);
  }

  getJwks(nowMs: number = Date.now()): JwksDocument {
    const rows = this.db
      .prepare('SELECT * FROM signing_keys ORDER BY created_at DESC')
      .all() as SigningKeyRow[];

    return buildJwks(
      rows.map((r) => ({
        publicKeyB64Url: r.public_key_b64url,
        kid: r.kid,
        status: r.status,
        notBefore: r.not_before,
        expiresAt: r.expires_at,
      })),
      nowMs,
    );
  }

  listKeys(): SigningKeyPublicDto[] {
    const rows = this.db
      .prepare('SELECT * FROM signing_keys ORDER BY created_at DESC')
      .all() as SigningKeyRow[];
    return rows.map(mapPublicDto);
  }

  rotate(opts?: { overlapSeconds?: number; actorId?: string }): SigningKeyPublicDto {
    const nowMs = Date.now();
    const overlapSeconds = opts?.overlapSeconds ?? 86400 * 30;
    const retireExpiresAt = addSecondsIso(nowMs, overlapSeconds);

    const newRow = runImmediateTransaction(this.db, () => {
      this.db
        .prepare(
          `UPDATE signing_keys
           SET status = 'retiring', expires_at = COALESCE(expires_at, ?)
           WHERE status = 'active'`,
        )
        .run(retireExpiresAt);

      return this.insertNewActiveKeyInTx(nowMs);
    });

    this.reloadFromDb();
    const epoch = this.epochs.bump('system', nowMs);

    this.bus?.emit({
      type: 'SIGNING_KEY_ROTATED',
      kid: newRow.kid,
      epoch,
      at: nowIso(nowMs),
    });

    this.auditLogs?.append({
      actorType: opts?.actorId ? 'admin' : 'system',
      actorId: opts?.actorId ?? 'system',
      action: 'signing_key.rotated',
      resourceType: 'signing_key',
      resourceId: newRow.kid,
      severity: 'high',
      metadata: { kid: newRow.kid, overlapSeconds },
    });

    this.webhooks?.enqueueEvent(
      'signing_key.rotated',
      {
        kid: newRow.kid,
        algorithm: newRow.algorithm,
        overlapSeconds,
        epoch,
      },
      null,
      nowMs,
    );

    return mapPublicDto(newRow);
  }

  revoke(
    kid: string,
    reason: string,
    actorId?: string,
  ): { revoked: SigningKeyPublicDto; replacement?: SigningKeyPublicDto } {
    const nowMs = Date.now();
    const outcome = runImmediateTransaction(this.db, () => {
      const target = this.db
        .prepare('SELECT * FROM signing_keys WHERE kid = ?')
        .get(kid) as SigningKeyRow | undefined;

      if (!target) {
        throw new CoreError('NOT_FOUND', `Signing key "${kid}" not found`, 404);
      }

      this.db
        .prepare(
          `UPDATE signing_keys
           SET status = 'revoked', revoke_reason = ?, expires_at = ?
           WHERE kid = ?`,
        )
        .run(reason, nowIso(nowMs), kid);

      const updatedTarget = this.db
        .prepare('SELECT * FROM signing_keys WHERE kid = ?')
        .get(kid) as SigningKeyRow;

      const remainingActive = this.db
        .prepare("SELECT id FROM signing_keys WHERE status = 'active' LIMIT 1")
        .get() as { id: string } | undefined;

      let replacementRow: SigningKeyRow | undefined;
      if (!remainingActive) {
        replacementRow = this.insertNewActiveKeyInTx(nowMs);
      }

      return {
        revoked: mapPublicDto(updatedTarget),
        replacement: replacementRow ? mapPublicDto(replacementRow) : undefined,
      };
    });

    this.reloadFromDb();
    const epoch = this.epochs.bump('system', nowMs);

    this.bus?.emit({
      type: 'SIGNING_KEY_REVOKED',
      kid,
      reason,
      epoch,
      at: nowIso(nowMs),
    });

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'signing_key.revoked',
      resourceType: 'signing_key',
      resourceId: kid,
      severity: 'critical',
      metadata: {
        kid,
        reason,
        replacementKid: outcome.replacement?.kid ?? null,
      },
    });

    this.webhooks?.enqueueEvent(
      'signing_key.revoked',
      {
        kid,
        reason,
        replacementKid: outcome.replacement?.kid ?? null,
        epoch,
      },
      null,
      nowMs,
    );

    return outcome;
  }
}
