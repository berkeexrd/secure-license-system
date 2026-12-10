import {
  type CoreContext,
  type Logger,
  parseIsoMs,
  type RevocationEvent,
  sha256Hex,
} from '@sls/core';
import type { ServerMetrics } from '../metrics.js';
import type { LiveTlsConnectionSnapshot, TlsRegistryHandle } from '../types.js';

export interface ManagedTlsConnection {
  readonly connectionId: string;
  readonly clientIp: string;
  readonly connectedAt: string;
  readonly tlsProtocol: string | null;
  readonly cipherName: string | null;
  authenticated: boolean;
  revoked: boolean;
  closed: boolean;
  leaseId: string | null;
  licenseId: string | null;
  machineId: string | null;
  productId: string | null;
  userIds: string[];
  fingerprintHash: string | null;
  rawFingerprint: string | null;
  componentHashes: string[];
  keyPrefix: string | null;
  clientVersion: string | null;
  leaseExpiresAtMs: number | null;
  lastActivityAt: string;
  forceRevoke(reason: string, code?: string): void;
}

function addToIndex(index: Map<string, Set<string>>, key: string, connId: string): void {
  let set = index.get(key);
  if (!set) {
    set = new Set();
    index.set(key, set);
  }
  set.add(connId);
}

function removeFromIndex(index: Map<string, Set<string>>, key: string, connId: string): void {
  const set = index.get(key);
  if (!set) return;
  set.delete(connId);
  if (set.size === 0) {
    index.delete(key);
  }
}

/**
 * O(1) secondary-indexed registry of live TLS v2 socket connections.
 * Subscribes synchronously to `core.bus.onAny(...)` so revocations, bans, kicks,
 * kill-switches, blacklist additions, and signing-key revocations push a signed
 * `SESSION_REVOKED` frame and tear down matching sockets in < 50 ms.
 */
export class TlsConnectionRegistry implements TlsRegistryHandle {
  private readonly core: CoreContext;
  private readonly logger: Logger;
  private readonly metrics: ServerMetrics;

  private readonly byId = new Map<string, ManagedTlsConnection>();
  private readonly byIp = new Map<string, Set<string>>();
  private readonly byLeaseId = new Map<string, Set<string>>();
  private readonly byLicenseId = new Map<string, Set<string>>();
  private readonly byMachineId = new Map<string, Set<string>>();
  private readonly byUserId = new Map<string, Set<string>>();
  private readonly byProductId = new Map<string, Set<string>>();
  private unsubscribeBus: (() => void) | null = null;

  constructor(deps: { core: CoreContext; logger: Logger; metrics: ServerMetrics }) {
    this.core = deps.core;
    this.logger = deps.logger;
    this.metrics = deps.metrics;
    this.unsubscribeBus = this.core.bus.onAny((event) => {
      this.handleRevocationEvent(event);
    });
  }

  close(): void {
    if (this.unsubscribeBus) {
      this.unsubscribeBus();
      this.unsubscribeBus = null;
    }
  }

  registerConnection(conn: ManagedTlsConnection): void {
    this.byId.set(conn.connectionId, conn);
    addToIndex(this.byIp, conn.clientIp, conn.connectionId);
  }

  indexAuthenticated(conn: ManagedTlsConnection): void {
    if (!this.byId.has(conn.connectionId)) return;
    if (conn.leaseId) addToIndex(this.byLeaseId, conn.leaseId, conn.connectionId);
    if (conn.licenseId) addToIndex(this.byLicenseId, conn.licenseId, conn.connectionId);
    if (conn.machineId) addToIndex(this.byMachineId, conn.machineId, conn.connectionId);
    if (conn.productId) addToIndex(this.byProductId, conn.productId, conn.connectionId);
    for (const uid of conn.userIds) {
      addToIndex(this.byUserId, uid, conn.connectionId);
    }
  }

  unregisterConnection(conn: ManagedTlsConnection): void {
    this.byId.delete(conn.connectionId);
    removeFromIndex(this.byIp, conn.clientIp, conn.connectionId);
    if (conn.leaseId) removeFromIndex(this.byLeaseId, conn.leaseId, conn.connectionId);
    if (conn.licenseId) removeFromIndex(this.byLicenseId, conn.licenseId, conn.connectionId);
    if (conn.machineId) removeFromIndex(this.byMachineId, conn.machineId, conn.connectionId);
    if (conn.productId) removeFromIndex(this.byProductId, conn.productId, conn.connectionId);
    for (const uid of conn.userIds) {
      removeFromIndex(this.byUserId, uid, conn.connectionId);
    }
  }

  count(): number {
    return this.byId.size;
  }

  countByIp(ip: string): number {
    return this.byIp.get(ip)?.size ?? 0;
  }

  listSnapshots(): LiveTlsConnectionSnapshot[] {
    const out: LiveTlsConnectionSnapshot[] = [];
    for (const c of this.byId.values()) {
      out.push({
        connectionId: c.connectionId,
        authenticated: c.authenticated,
        leaseId: c.leaseId,
        licenseId: c.licenseId,
        machineId: c.machineId,
        productId: c.productId,
        userId: c.userIds[0] ?? null,
        clientIp: c.clientIp,
        clientVersion: c.clientVersion,
        connectedAt: c.connectedAt,
        lastActivityAt: c.lastActivityAt,
        tlsProtocol: c.tlsProtocol,
        cipherName: c.cipherName,
      });
    }
    return out;
  }

  private kickSet(ids: Set<string> | undefined, reason: string, code: string): number {
    if (!ids || ids.size === 0) return 0;
    let kicked = 0;
    for (const connId of [...ids]) {
      const conn = this.byId.get(connId);
      if (conn && !conn.revoked && !conn.closed) {
        conn.forceRevoke(reason, code);
        this.metrics.recordTlsRevoked();
        kicked++;
      }
    }
    return kicked;
  }

  kickByLeaseId(leaseId: string, reason: string, code = 'SESSION_REVOKED'): number {
    return this.kickSet(this.byLeaseId.get(leaseId), reason, code);
  }

  kickByLicenseId(licenseId: string, reason: string, code = 'SESSION_REVOKED'): number {
    return this.kickSet(this.byLicenseId.get(licenseId), reason, code);
  }

  kickByMachineId(machineId: string, reason: string, code = 'SESSION_REVOKED'): number {
    return this.kickSet(this.byMachineId.get(machineId), reason, code);
  }

  kickByUserId(userId: string, reason: string, code = 'SESSION_REVOKED'): number {
    return this.kickSet(this.byUserId.get(userId), reason, code);
  }

  kickByProductId(productId: string, reason: string, code = 'KILL_SWITCH_ACTIVE'): number {
    return this.kickSet(this.byProductId.get(productId), reason, code);
  }

  kickAll(reason: string, code = 'SESSION_REVOKED'): number {
    let kicked = 0;
    for (const conn of [...this.byId.values()]) {
      if (!conn.revoked && !conn.closed) {
        conn.forceRevoke(reason, code);
        this.metrics.recordTlsRevoked();
        kicked++;
      }
    }
    return kicked;
  }

  /**
   * Scans live authenticated TLS connections and revokes any whose lease has
   * expired or become non-active in SQLite.
   */
  sweepDeadLeases(nowMs: number = Date.now()): number {
    let kicked = 0;
    for (const conn of [...this.byId.values()]) {
      if (!conn.authenticated || !conn.leaseId || conn.revoked || conn.closed) continue;
      const lease = this.core.machinesAndLeases.getLeaseById(conn.leaseId);
      const isExpired =
        !lease ||
        lease.status !== 'active' ||
        parseIsoMs(lease.expiresAt) <= nowMs ||
        (conn.leaseExpiresAtMs !== null && conn.leaseExpiresAtMs <= nowMs);
      if (isExpired) {
        conn.forceRevoke('Lease expired or terminated', 'HEARTBEAT_DEAD');
        this.metrics.recordTlsRevoked();
        kicked++;
      }
    }
    return kicked;
  }

  private recheckBlacklists(productId: string | null): void {
    const nowMs = Date.now();
    const candidates: ManagedTlsConnection[] =
      productId === null
        ? [...this.byId.values()]
        : [...(this.byProductId.get(productId) ?? [])]
            .map((id) => this.byId.get(id))
            .filter((c): c is ManagedTlsConnection => c !== undefined);

    for (const conn of candidates) {
      if (conn.revoked || conn.closed) continue;
      let blocked = false;
      let reason = 'Blocked by blacklist';

      const primaryUser = conn.userIds[0] ? this.core.users.getById(conn.userIds[0]) : null;
      const hwids = [conn.fingerprintHash, conn.rawFingerprint].filter(
        (v): v is string => typeof v === 'string' && v.length > 0,
      );
      const bl = this.core.blacklists.check({
        productId: conn.productId,
        ip: conn.clientIp,
        hwids,
        componentHashes: conn.componentHashes,
        userId: primaryUser?.id ?? (conn.userIds[0] ?? null),
        username: primaryUser?.username ?? null,
        emailHash: primaryUser ? sha256Hex(primaryUser.email.trim().toLowerCase()) : null,
        keyPrefix: conn.keyPrefix,
        nowMs,
      });
      if (bl.blocked) {
        blocked = true;
        reason = bl.reason ?? reason;
      }

      if (!blocked && conn.userIds.length > 1) {
        for (let i = 1; i < conn.userIds.length; i++) {
          const extra = this.core.users.getById(conn.userIds[i]);
          const blExtra = this.core.blacklists.check({
            productId: conn.productId,
            userId: conn.userIds[i],
            username: extra?.username ?? null,
            emailHash: extra ? sha256Hex(extra.email.trim().toLowerCase()) : null,
            nowMs,
          });
          if (blExtra.blocked) {
            blocked = true;
            reason = blExtra.reason ?? reason;
            break;
          }
        }
      }

      if (blocked) {
        conn.forceRevoke(reason, 'BLACKLISTED');
        this.metrics.recordTlsRevoked();
      }
    }
  }

  private handleRevocationEvent(event: RevocationEvent): void {
    try {
      switch (event.type) {
        case 'LICENSE_REVOKED':
          this.kickByLicenseId(event.licenseId, event.reason ?? 'License revoked', 'REVOKED');
          break;
        case 'LICENSE_SUSPENDED':
          this.kickByLicenseId(event.licenseId, event.reason ?? 'License suspended', 'SUSPENDED');
          break;
        case 'LICENSE_BANNED':
          this.kickByLicenseId(event.licenseId, event.reason ?? 'License banned', 'BANNED');
          break;
        case 'LICENSE_FROZEN':
          this.kickByLicenseId(event.licenseId, event.reason ?? 'License frozen', 'FROZEN');
          break;
        case 'LICENSE_ROTATED':
          this.kickByLicenseId(event.licenseId, event.reason ?? 'License key rotated', 'REVOKED');
          break;
        case 'LICENSE_UPDATED': {
          const ids = this.byLicenseId.get(event.licenseId);
          if (ids && ids.size > 0) {
            const nowMs = Date.now();
            const license = this.core.licenses.getById(event.licenseId);
            const policy = license ? this.core.policies.getById(license.policyId) : null;

            for (const connId of [...ids]) {
              const conn = this.byId.get(connId);
              if (!conn || conn.revoked || conn.closed || !conn.leaseId) continue;

              const lease = this.core.machinesAndLeases.getLeaseById(conn.leaseId);
              if (!lease || lease.status !== 'active') {
                const isDeadOrExpired = lease?.status === 'dead' || lease?.status === 'expired';
                conn.forceRevoke(
                  isDeadOrExpired
                    ? 'Lease expired or terminated'
                    : (lease?.revokeReason ?? 'Lease revoked'),
                  isDeadOrExpired ? 'HEARTBEAT_DEAD' : 'REVOKED',
                );
                this.metrics.recordTlsRevoked();
                continue;
              }

              if (!license) {
                conn.forceRevoke('License not found', 'REVOKED');
                this.metrics.recordTlsRevoked();
                continue;
              }

              if (
                license.status === 'banned' ||
                license.status === 'revoked' ||
                license.status === 'suspended' ||
                license.status === 'frozen' ||
                license.status === 'expired'
              ) {
                const statusCode =
                  license.status === 'banned'
                    ? 'BANNED'
                    : license.status === 'revoked'
                      ? 'REVOKED'
                      : license.status === 'suspended'
                        ? 'SUSPENDED'
                        : license.status === 'frozen'
                          ? 'FROZEN'
                          : 'EXPIRED';
                conn.forceRevoke(license.revokeReason ?? `License is ${license.status}`, statusCode);
                this.metrics.recordTlsRevoked();
                continue;
              }

              if (
                (license.startsAt && parseIsoMs(license.startsAt) > nowMs) ||
                (license.expiresAt !== null &&
                  parseIsoMs(license.expiresAt) + (policy?.gracePeriodSeconds ?? 0) * 1000 <= nowMs)
              ) {
                conn.forceRevoke('License has expired', 'EXPIRED');
                this.metrics.recordTlsRevoked();
                continue;
              }

              // Synchronize live `conn.userIds` and secondary `byUserId` index (e.g. after /register, /upgrade, or transfer(clearMachines: false))
              const nextUserIds = [
                ...new Set(
                  [lease.userId, license.userId].filter((u): u is string => Boolean(u)),
                ),
              ];
              const nextSet = new Set(nextUserIds);
              for (const oldUid of conn.userIds) {
                if (!nextSet.has(oldUid)) {
                  removeFromIndex(this.byUserId, oldUid, conn.connectionId);
                }
              }
              for (const newUid of nextUserIds) {
                addToIndex(this.byUserId, newUid, conn.connectionId);
              }
              conn.userIds = nextUserIds;

              // Enforce active status & multi-dimensional user blacklists for all bound owners/lease users
              let kicked = false;
              for (const uid of nextUserIds) {
                const owner = this.core.users.getById(uid);
                if (!owner || owner.status !== 'active') {
                  conn.forceRevoke(
                    owner?.banReason ?? 'Account inactive',
                    owner?.status === 'banned' ? 'BANNED' : 'SUSPENDED',
                  );
                  this.metrics.recordTlsRevoked();
                  kicked = true;
                  break;
                }
                const bl = this.core.blacklists.check({
                  productId: conn.productId,
                  userId: owner.id,
                  username: owner.username,
                  emailHash: sha256Hex(owner.email.trim().toLowerCase()),
                  nowMs,
                });
                if (bl.blocked) {
                  conn.forceRevoke(bl.reason ?? 'Blacklisted', 'BLACKLISTED');
                  this.metrics.recordTlsRevoked();
                  kicked = true;
                  break;
                }
              }
              if (kicked) continue;
            }
          }
          break;
        }
        case 'MACHINE_DEACTIVATED':
        case 'HWID_RESET':
          if (event.machineId) {
            this.kickByMachineId(
              event.machineId,
              event.reason ?? 'Machine deactivated or HWID reset',
              'REVOKED',
            );
          } else {
            this.kickByLicenseId(
              event.licenseId,
              event.reason ?? 'License hardware reset',
              'REVOKED',
            );
          }
          break;
        case 'LEASE_REVOKED':
        case 'SESSION_KICKED':
          this.kickByLeaseId(event.leaseId, event.reason ?? 'Session terminated', 'SESSION_REVOKED');
          break;
        case 'USER_BANNED':
          this.kickByUserId(event.userId, event.reason ?? 'User banned', 'BANNED');
          break;
        case 'USER_SESSIONS_KICKED':
          this.kickByUserId(event.userId, event.reason ?? 'User sessions kicked', 'SESSION_REVOKED');
          break;
        case 'USER_PASSWORD_RESET':
          this.kickByUserId(event.userId, event.reason ?? 'Password reset', 'SESSION_REVOKED');
          break;
        case 'USER_UPDATED': {
          const u = this.core.users.getById(event.userId);
          if (!u || u.status !== 'active') {
            this.kickByUserId(
              event.userId,
              u?.banReason ?? 'User account is no longer active',
              u?.status === 'suspended' ? 'SUSPENDED' : 'BANNED',
            );
          } else {
            const nowMs = Date.now();
            const emailHash = sha256Hex(u.email.trim().toLowerCase());
            for (const connId of [...(this.byUserId.get(event.userId) ?? [])]) {
              const conn = this.byId.get(connId);
              if (!conn || conn.revoked || conn.closed) continue;
              const bl = this.core.blacklists.check({
                productId: conn.productId,
                userId: u.id,
                username: u.username,
                emailHash,
                nowMs,
              });
              if (bl.blocked) {
                conn.forceRevoke(bl.reason ?? 'Blacklisted', 'BLACKLISTED');
                this.metrics.recordTlsRevoked();
              }
            }
          }
          break;
        }
        case 'PRODUCT_KILL_SWITCH':
          // CRITICAL: Only disconnect live clients when kill-switch is turned ON!
          if (event.enabled === true) {
            this.kickByProductId(
              event.productId,
              event.message ?? 'Product kill switch enabled',
              'KILL_SWITCH_ACTIVE',
            );
          }
          break;
        case 'BLACKLIST_UPDATED':
          this.recheckBlacklists(event.productId);
          break;
        case 'SIGNING_KEY_REVOKED':
          this.kickAll(
            event.reason ?? 'Signing key revoked; client reconnect required',
            'SIGNING_KEY_REVOKED',
          );
          break;
        default:
          break;
      }
    } catch (err) {
      this.logger.warn({ err, eventType: event.type }, 'Error dispatching revocation event to TLS sockets');
    }
  }
}
