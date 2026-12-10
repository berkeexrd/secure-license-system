import { Transform, type TransformCallback } from 'node:stream';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import {
  CoreError,
  hashOpaqueToken,
  parseIsoMs,
  sanitizeVaultMimeTypeForHeader,
  sha256Hex,
} from '@sls/core';
import { z } from 'zod';
import {
  setPreferredKidFromLeaseToken,
  verifyActiveClientLease,
} from '../../middleware/auth.js';
import {
  clientEnvelope,
  extractRequestReplayMeta,
} from '../../middleware/envelope.js';
import { HttpServerError } from '../../middleware/error-handler.js';
import type { ServerContext } from '../../types.js';
import {
  enforceOptionalReplayAndSkew,
  optionalTimestampSchema,
  parseSingleHttpRangeHeader,
  wrapPayloadSimpleX25519,
  wrapPayloadWithX25519,
} from './helpers.js';

const variablesBodySchema = z.object({
  leaseToken: z.string().min(16).max(256),
  keys: z.array(z.string().min(1).max(128)).max(128).optional(),
  clientX25519Pub: z.string().max(512).optional(),
  nonce: z.string().max(256).optional(),
  timestamp: optionalTimestampSchema,
});

const listFilesBodySchema = z.object({
  leaseToken: z.string().min(16).max(256),
  nonce: z.string().max(256).optional(),
  timestamp: optionalTimestampSchema,
});

const fileTicketParamsSchema = z.object({
  fileid: z.string().trim().min(1).max(128),
});

const fileTicketBodySchema = z.object({
  leaseToken: z.string().min(16).max(256),
  ttlSeconds: z.number().int().min(5).max(300).optional(),
  nonce: z.string().max(256).optional(),
  timestamp: optionalTimestampSchema,
});

const fileDownloadQuerySchema = z.object({
  ticket: z.string().trim().min(16).max(256),
});

const proxyWebhookParamsSchema = z.object({
  webhookId: z.string().uuid(),
});

const proxyWebhookBodySchema = z.object({
  leaseToken: z.string().min(16).max(256),
  payload: z.record(z.string(), z.unknown()).default({}),
  nonce: z.string().max(256).optional(),
  timestamp: optionalTimestampSchema,
});

function stripControlAndSeparators(input: string): string {
  let out = '';
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    if (ch <= 0x1f || ch === 0x7f || ch === 0x2f || ch === 0x5c) continue;
    out += input[i];
  }
  return out;
}

function toSafeAsciiFilename(input: string): string {
  let out = '';
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    if (ch < 0x20 || ch >= 0x7f) {
      out += '_';
    } else if (ch === 0x22 || ch === 0x5c || ch === 0x2f || ch === 0x3b) {
      out += '_';
    } else {
      out += input[i];
    }
  }
  return out;
}

function toWellFormedUtf16(input: string): string {
  const maybeFn = (input as unknown as { toWellFormed?: () => string }).toWellFormed;
  if (typeof maybeFn === 'function') {
    return maybeFn.call(input);
  }
  return input.replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, '\uFFFD');
}

function buildContentDispositionHeader(rawFilename: string): string {
  // Extract basename across POSIX '/' and Windows '\' separators
  const normalized = rawFilename.replace(/\\/g, '/');
  const lastSlash = normalized.lastIndexOf('/');
  const base = lastSlash >= 0 ? normalized.slice(lastSlash + 1) : normalized;

  const cleanedUtf8 = stripControlAndSeparators(base).replace(/\.\./g, '').trim();
  const safeUtf8 =
    cleanedUtf8.length > 0 && cleanedUtf8 !== '.' ? cleanedUtf8 : 'download.bin';

  const cleanedAscii = toSafeAsciiFilename(safeUtf8).replace(/\.\./g, '').trim();
  const safeAscii =
    cleanedAscii.length > 0 && !/^[._]+$/.test(cleanedAscii) ? cleanedAscii : 'download.bin';

  const rfc5987 = encodeURIComponent(toWellFormedUtf16(safeUtf8)).replace(
    /[!'()*]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  );
  return `attachment; filename="${safeAscii}"; filename*=UTF-8''${rfc5987}`;
}

export function registerClientVaultRoutes(app: FastifyInstance, ctx: ServerContext): void {
  const routeOpts = { bodyLimit: 65_536, config: { compress: false as const } };

  // 12. POST /api/v1/client/variables
  app.post(
    '/api/v1/client/variables',
    routeOpts,
    async (request: FastifyRequest, reply: FastifyReply) => {
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;

      const body = variablesBodySchema.parse(request.body ?? {});
      const replay = extractRequestReplayMeta(request, body as unknown as Record<string, unknown>);
      request.slsResponseNonce = replay.responseNonce;
      setPreferredKidFromLeaseToken(ctx.core, request, body.leaseToken);

      const replayErr = enforceOptionalReplayAndSkew(
        ctx,
        'client:variables',
        replay,
        request.slsClientIp,
        nowMs,
      );
      if (replayErr) {
        return reply.code(replayErr.statusCode).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: replayErr.code,
            message: replayErr.message,
            serverTime: nowMs,
            nonce: replay.responseNonce,
            data: replayErr.data,
          }),
        );
      }

      const verified = verifyActiveClientLease(
        ctx.core,
        body.leaseToken,
        request.slsClientIp,
        nowMs,
      );
      request.slsPreferredKid = verified.product.signingKid;

      const resolved = ctx.core.variables.resolveForLease({
        productId: verified.product.id,
        policyId: verified.policy.id,
        licenseId: verified.license.id,
        userId: verified.license.userId ?? verified.lease.userId,
        activeEntitlementSlugs: verified.activeEntitlementSlugs,
        keys: body.keys,
      });

      if (body.clientX25519Pub) {
        const aad = `vars:${verified.product.id}:${verified.license.id}:${verified.lease.id}`;
        const encryptedPayload = wrapPayloadWithX25519(body.clientX25519Pub, resolved, aad);
        const simpleWrapped = wrapPayloadSimpleX25519(
          body.clientX25519Pub,
          resolved,
          'sls-v2-variables',
        );
        return reply.code(200).send(
          clientEnvelope({
            success: true,
            valid: true,
            code: 'VALID',
            message: 'Encrypted runtime variables resolved',
            serverTime: nowMs,
            nonce: replay.responseNonce,
            data: {
              encrypted: true,
              encryptedPayload,
              ...simpleWrapped,
            },
          }),
        );
      }

      return reply.code(200).send(
        clientEnvelope({
          success: true,
          valid: true,
          code: 'VALID',
          message: 'Runtime variables resolved',
          serverTime: nowMs,
          nonce: replay.responseNonce,
          data: {
            encrypted: false,
            variables: resolved,
          },
        }),
      );
    },
  );

  // 13. POST /api/v1/client/files
  app.post(
    '/api/v1/client/files',
    routeOpts,
    async (request: FastifyRequest, reply: FastifyReply) => {
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;

      const body = listFilesBodySchema.parse(request.body ?? {});
      const replay = extractRequestReplayMeta(request, body as unknown as Record<string, unknown>);
      request.slsResponseNonce = replay.responseNonce;
      setPreferredKidFromLeaseToken(ctx.core, request, body.leaseToken);

      const replayErr = enforceOptionalReplayAndSkew(
        ctx,
        'client:files',
        replay,
        request.slsClientIp,
        nowMs,
      );
      if (replayErr) {
        return reply.code(replayErr.statusCode).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: replayErr.code,
            message: replayErr.message,
            serverTime: nowMs,
            nonce: replay.responseNonce,
            data: replayErr.data,
          }),
        );
      }

      const verified = verifyActiveClientLease(
        ctx.core,
        body.leaseToken,
        request.slsClientIp,
        nowMs,
      );
      request.slsPreferredKid = verified.product.signingKid;

      const files = ctx.core.fileVault
        .listAuthorizedFilesForLease({
          productId: verified.product.id,
          activeEntitlementSlugs: verified.activeEntitlementSlugs,
          userRole: verified.ownerUser?.role ?? verified.leaseUser?.role ?? null,
        })
        .map((f) => ({
          ...f,
          product_id: f.productId,
          mime_type: f.mimeType,
          file_size: f.fileSize,
          sha256_hash: f.sha256Hash,
          required_entitlement: f.requiredEntitlement,
          is_active: f.isActive,
          download_count: f.downloadCount,
          created_at: f.createdAt,
          updated_at: f.updatedAt,
        }));

      return reply.code(200).send(
        clientEnvelope({
          success: true,
          valid: true,
          code: 'VALID',
          message: 'Authorized files listed',
          serverTime: nowMs,
          nonce: replay.responseNonce,
          data: { files },
        }),
      );
    },
  );

  // 14. POST /api/v1/client/files/:fileid/ticket
  app.post(
    '/api/v1/client/files/:fileid/ticket',
    routeOpts,
    async (request: FastifyRequest, reply: FastifyReply) => {
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;

      const params = fileTicketParamsSchema.parse(request.params);
      const body = fileTicketBodySchema.parse(request.body ?? {});
      const replay = extractRequestReplayMeta(request, body as unknown as Record<string, unknown>);
      request.slsResponseNonce = replay.responseNonce;
      setPreferredKidFromLeaseToken(ctx.core, request, body.leaseToken);

      const replayErr = enforceOptionalReplayAndSkew(
        ctx,
        'client:file_ticket',
        replay,
        request.slsClientIp,
        nowMs,
      );
      if (replayErr) {
        return reply.code(replayErr.statusCode).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: replayErr.code,
            message: replayErr.message,
            serverTime: nowMs,
            nonce: replay.responseNonce,
            data: replayErr.data,
          }),
        );
      }

      const verified = verifyActiveClientLease(
        ctx.core,
        body.leaseToken,
        request.slsClientIp,
        nowMs,
      );
      request.slsPreferredKid = verified.product.signingKid;

      const file = ctx.core.fileVault.getActiveFileByFileId(verified.product.id, params.fileid);
      if (!file) {
        throw new CoreError('NOT_FOUND', `File "${params.fileid}" not found`, 404);
      }

      // Pass internal UUID `file.id` to FileVaultService!
      const issued = ctx.core.fileVault.issueDownloadTicket({
        fileId: file.id,
        leaseId: verified.lease.id,
        licenseId: verified.license.id,
        ttlSeconds: body.ttlSeconds ?? 30,
        nowMs,
      });

      return reply.code(200).send(
        clientEnvelope({
          success: true,
          valid: true,
          code: 'VALID',
          message: 'Single-use download ticket issued',
          serverTime: nowMs,
          nonce: replay.responseNonce,
          data: {
            ticket: issued.ticket,
            expiresAt: issued.expiresAt,
            fileid: file.fileid,
            filename: file.filename,
            fileSize: file.fileSize,
            sha256Hash: file.sha256Hash,
            downloadUrl: `/api/v1/client/files/${encodeURIComponent(file.fileid)}/download?ticket=${encodeURIComponent(issued.ticket)}`,
          },
        }),
      );
    },
  );

  // 15. GET /api/v1/client/files/:fileid/download?ticket=<tok>
  app.get(
    '/api/v1/client/files/:fileid/download',
    { ...routeOpts, exposeHeadRoute: false },
    async (request: FastifyRequest, reply: FastifyReply) => {
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;

      const params = fileTicketParamsSchema.parse(request.params);
      const query = fileDownloadQuerySchema.parse(request.query ?? {});

      // Pre-check ticket state, fileid match, blacklist & Range BEFORE consuming single-use ticket!
      const tokenHash = hashOpaqueToken(query.ticket, ctx.core.config.tokenPepperBuf, 'ticket');
      const preRow = ctx.core.db
        .prepare(
          `SELECT t.file_id, t.used_at, t.expires_at, t.lease_id, t.license_id,
                  f.fileid, f.file_size, f.product_id, f.is_active
           FROM download_tickets t
           JOIN files f ON f.id = t.file_id
           WHERE t.token_hash = ?`,
        )
        .get(tokenHash) as
        | {
            file_id: string;
            used_at: string | null;
            expires_at: string;
            lease_id: string;
            license_id: string;
            fileid: string;
            file_size: number;
            product_id: string;
            is_active: number;
          }
        | undefined;

      if (preRow) {
        const prod = ctx.core.products.getById(preRow.product_id);
        request.slsPreferredKid = prod?.signingKid ?? null;
      }

      if (
        !preRow ||
        preRow.fileid !== params.fileid ||
        preRow.used_at !== null ||
        parseIsoMs(preRow.expires_at) <= nowMs ||
        preRow.is_active !== 1
      ) {
        throw new CoreError(
          'DOWNLOAD_TICKET_INVALID',
          'Download ticket is invalid, expired, or already used',
          403,
        );
      }

      // Post-ticket live machine status & blacklist enforcement across IP, HWID/components, keyPrefix & users BEFORE burning ticket
      const licRow = ctx.core.db
        .prepare('SELECT key_prefix, user_id FROM licenses WHERE id = ?')
        .get(preRow.license_id) as { key_prefix: string; user_id: string | null } | undefined;
      const leaseRow = ctx.core.db
        .prepare('SELECT machine_id, user_id FROM leases WHERE id = ?')
        .get(preRow.lease_id) as { machine_id: string | null; user_id: string | null } | undefined;

      let machineFpHash: string | null = null;
      let componentHashes: string[] = [];
      if (leaseRow?.machine_id) {
        const mRow = ctx.core.db
          .prepare('SELECT status, fingerprint_hash FROM machines WHERE id = ?')
          .get(leaseRow.machine_id) as { status: string; fingerprint_hash: string } | undefined;
        if (!mRow || mRow.status !== 'active') {
          throw new HttpServerError(
            mRow?.status === 'dead' ? 'HEARTBEAT_DEAD' : 'REVOKED',
            mRow?.status === 'dead'
              ? 'Associated machine heartbeat is dead'
              : 'Associated machine is not active',
            403,
          );
        }
        machineFpHash = mRow.fingerprint_hash;
        const compRows = ctx.core.db
          .prepare('SELECT component_hash FROM machine_components WHERE machine_id = ?')
          .all(leaseRow.machine_id) as Array<{ component_hash: string }>;
        componentHashes = compRows.map((c) => c.component_hash);
      }

      const ownerUser = licRow?.user_id ? ctx.core.users.getById(licRow.user_id) : null;
      const leaseUser =
        leaseRow?.user_id && leaseRow.user_id !== licRow?.user_id
          ? ctx.core.users.getById(leaseRow.user_id)
          : ownerUser;
      const primaryUser = ownerUser ?? leaseUser;

      const bl = ctx.core.blacklists.check({
        productId: preRow.product_id,
        ip: request.slsClientIp,
        hwid: machineFpHash,
        componentHashes,
        userId: primaryUser?.id ?? null,
        username: primaryUser?.username ?? null,
        emailHash: primaryUser ? sha256Hex(primaryUser.email.trim().toLowerCase()) : null,
        keyPrefix: licRow?.key_prefix ?? null,
        nowMs,
      });
      if (bl.blocked) {
        throw new CoreError('BLACKLISTED', bl.reason ?? 'Download blocked by blacklist rule', 403);
      }
      if (ownerUser && leaseUser && ownerUser.id !== leaseUser.id) {
        const bl2 = ctx.core.blacklists.check({
          productId: preRow.product_id,
          userId: leaseUser.id,
          username: leaseUser.username,
          emailHash: sha256Hex(leaseUser.email.trim().toLowerCase()),
          nowMs,
        });
        if (bl2.blocked) {
          throw new CoreError('BLACKLISTED', bl2.reason ?? 'Download blocked by blacklist rule', 403);
        }
      }

      const rawRangeHeader = request.headers.range;
      let parsedRange: { start: number; end: number } | undefined;
      if (rawRangeHeader !== undefined) {
        const rangeStr = Array.isArray(rawRangeHeader) ? rawRangeHeader[0] : rawRangeHeader;
        const parsed = parseSingleHttpRangeHeader(rangeStr, preRow.file_size);
        if (!parsed.ok) {
          reply.header('Content-Range', `bytes */${preRow.file_size}`);
          throw new CoreError(
            'RANGE_NOT_SATISFIABLE',
            'Requested byte range is not satisfiable',
            416,
          );
        }
        parsedRange = parsed.range;
      }

      // Atomically consume single-use ticket (verifies live lease, license, product kill-switch, user, entitlements, roles + FROM_FIRST_DOWNLOAD)
      const consumed = ctx.core.fileVault.consumeDownloadTicket(
        query.ticket,
        preRow.file_id,
        nowMs,
      );

      // Open O(1) RAM AES-256-GCM decrypt stream (with optional full-tag-verified Range slicer)
      const decrypted = ctx.core.fileVault.createDecryptStream(consumed.file.id, parsedRange);

      const logId = ctx.core.fileVault.startDownloadLog({
        fileId: consumed.file.id,
        licenseId: consumed.licenseId,
        userId: consumed.userId,
        leaseId: consumed.leaseId,
        clientIp: request.slsClientIp,
        fileSize: consumed.file.fileSize,
      });

      let bytesSent = 0;
      let finalized = false;
      const finishOk = (): void => {
        if (finalized) return;
        finalized = true;
        try {
          ctx.core.fileVault.completeDownloadLog(logId, bytesSent);
        } catch {
          // ignore logging error
        }
      };
      const finishErr = (errMsg: string, cancelled: boolean): void => {
        if (finalized) return;
        finalized = true;
        try {
          ctx.core.fileVault.failDownloadLog(logId, errMsg, bytesSent, cancelled);
        } catch {
          // ignore logging error
        }
      };

      const contentDisposition = buildContentDispositionHeader(consumed.file.filename);

      // Zero-byte files: drain AES-256-GCM stream BEFORE emitting HTTP 200 headers so a tampered tag/blob fails with a signed 500!
      if (decrypted.contentLength === 0) {
        try {
          for await (const _chunk of decrypted.stream) {
            // Drain 0-byte decrypt stream to trigger decipher._final() 16-byte GCM auth-tag verification
          }
        } catch (err) {
          const errMsg = err instanceof Error ? err.message : 'Vault integrity verification failed';
          finishErr(errMsg, false);
          throw new HttpServerError('VAULT_INTEGRITY_ERROR', 'File integrity verification failed', 500);
        }
        finishOk();
        request.slsSkipSigning = true;
        const safeMimeType = sanitizeVaultMimeTypeForHeader(consumed.file.mimeType);
        reply
          .code(200)
          .header('Content-Type', safeMimeType)
          .header('Content-Length', '0')
          .header('X-Content-SHA256', consumed.file.sha256Hash)
          .header('Accept-Ranges', 'bytes')
          .header('Content-Disposition', contentDisposition)
          .header('Cache-Control', 'no-store');
        return reply.send(Buffer.alloc(0));
      }

      // Non-zero files (200 full & 206 Range): hold back 1 single trailing byte (O(1) RAM) until `_flush()`,
      // which ONLY runs after upstream `decipher._final()` verifies the full 16-byte AES-256-GCM auth tag.
      // Also commits `completeDownloadLog()` synchronously BEFORE pushing the final byte so clients never
      // observe EOF before SQLite reflects `'completed'`.
      let held: Buffer | null = null;
      const counter = new Transform({
        transform(chunk: Buffer, _encoding: BufferEncoding, cb: TransformCallback) {
          if (chunk.byteLength === 0) {
            cb();
            return;
          }
          if (held !== null) {
            bytesSent += held.byteLength;
            this.push(held);
          }
          if (chunk.byteLength > 1) {
            const head = chunk.subarray(0, chunk.byteLength - 1);
            bytesSent += head.byteLength;
            this.push(head);
            held = Buffer.from(chunk.subarray(chunk.byteLength - 1));
          } else {
            held = Buffer.from(chunk);
          }
          cb();
        },
        flush(cb: TransformCallback) {
          if (held !== null) {
            bytesSent += held.byteLength;
          }
          finishOk();
          if (held !== null) {
            this.push(held);
            held = null;
          }
          cb();
        },
      });

      decrypted.stream.on('error', (err) => {
        finishErr(err.message, false);
        counter.destroy(err);
      });
      counter.on('error', (err) => {
        finishErr(err.message, false);
      });
      counter.once('close', () => {
        if (!decrypted.stream.destroyed) {
          decrypted.stream.destroy();
        }
      });
      reply.raw.once('close', () => {
        if (!reply.raw.writableEnded && !finalized) {
          finishErr('Client disconnected', true);
          decrypted.stream.destroy();
          counter.destroy();
        }
      });

      decrypted.stream.pipe(counter);

      // Skip HTTP JSON signature on raw binary artifact stream (headers still carry X-Content-SHA256)
      request.slsSkipSigning = true;

      const safeMimeType = sanitizeVaultMimeTypeForHeader(consumed.file.mimeType);
      reply
        .header('Content-Type', safeMimeType)
        .header('Content-Length', String(decrypted.contentLength))
        .header('X-Content-SHA256', consumed.file.sha256Hash)
        .header('Accept-Ranges', 'bytes')
        .header('Content-Disposition', contentDisposition)
        .header('Cache-Control', 'no-store');

      if (decrypted.range) {
        reply
          .code(206)
          .header(
            'Content-Range',
            `bytes ${decrypted.range.start}-${decrypted.range.end}/${decrypted.range.total}`,
          );
      } else {
        reply.code(200);
      }

      return reply.send(counter);
    },
  );

  // 16. POST /api/v1/client/webhooks/:webhookId/proxy
  app.post(
    '/api/v1/client/webhooks/:webhookId/proxy',
    routeOpts,
    async (request: FastifyRequest, reply: FastifyReply) => {
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;

      const params = proxyWebhookParamsSchema.parse(request.params);
      const body = proxyWebhookBodySchema.parse(request.body ?? {});
      const replay = extractRequestReplayMeta(request, body as unknown as Record<string, unknown>);
      request.slsResponseNonce = replay.responseNonce;
      setPreferredKidFromLeaseToken(ctx.core, request, body.leaseToken);

      const replayErr = enforceOptionalReplayAndSkew(
        ctx,
        'client:webhook_proxy',
        replay,
        request.slsClientIp,
        nowMs,
      );
      if (replayErr) {
        return reply.code(replayErr.statusCode).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: replayErr.code,
            message: replayErr.message,
            serverTime: nowMs,
            nonce: replay.responseNonce,
            data: replayErr.data,
          }),
        );
      }

      const verified = verifyActiveClientLease(
        ctx.core,
        body.leaseToken,
        request.slsClientIp,
        nowMs,
      );
      request.slsPreferredKid = verified.product.signingKid;

      const result = await ctx.webhookWorker.executeClientProxy({
        webhookId: params.webhookId,
        productId: verified.product.id,
        licenseId: verified.license.id,
        leaseId: verified.lease.id,
        payload: body.payload,
      });

      return reply.code(200).send(
        clientEnvelope({
          success: result.statusCode >= 200 && result.statusCode < 300,
          valid: true,
          code: 'VALID',
          message: 'Client proxy webhook executed',
          serverTime: nowMs,
          nonce: replay.responseNonce,
          data: {
            statusCode: result.statusCode,
            headers: result.headers,
            body: result.body,
            latencyMs: result.latencyMs,
          },
        }),
      );
    },
  );
}
