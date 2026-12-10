import crypto from 'node:crypto';
import fs from 'node:fs';
import type net from 'node:net';
import tls from 'node:tls';
import { type CoreContext, type Logger, normalizeIp } from '@sls/core';
import type { ServerConfig } from '../config.js';
import type { ServerMetrics } from '../metrics.js';
import type { TelemetryBatcherHandle, TlsServerStatus } from '../types.js';
import { TlsV2ConnectionSession } from './handlers.js';
import type { TlsConnectionRegistry } from './registry.js';

// Strictly AEAD-only cipher suites for TLS 1.2 & TLS 1.3 — zero CBC, RC4, 3DES, MD5, SHA1, or NULL
const AEAD_TLS12_CIPHERS = [
  'ECDHE-ECDSA-AES256-GCM-SHA384',
  'ECDHE-RSA-AES256-GCM-SHA384',
  'ECDHE-ECDSA-CHACHA20-POLY1305',
  'ECDHE-RSA-CHACHA20-POLY1305',
  'ECDHE-ECDSA-AES128-GCM-SHA256',
  'ECDHE-RSA-AES128-GCM-SHA256',
  '!aNULL',
  '!eNULL',
  '!CBC',
  '!RC4',
  '!3DES',
  '!MD5',
  '!SHA1',
].join(':');

const AEAD_TLS13_CIPHERSUITES = [
  'TLS_AES_256_GCM_SHA384',
  'TLS_CHACHA20_POLY1305_SHA256',
  'TLS_AES_128_GCM_SHA256',
].join(':');

export class TlsSocketServer {
  private readonly core: CoreContext;
  private readonly config: ServerConfig;
  private readonly logger: Logger;
  private readonly metrics: ServerMetrics;
  private readonly registry: TlsConnectionRegistry;
  private readonly telemetryBatcher: TelemetryBatcherHandle;
  private readonly isMaintenanceMode: () => boolean;

  private server: tls.Server | null = null;
  private listeningPort: number | null = null;
  private certSubject: string | null = null;
  private certValidTo: string | null = null;
  private spkiSha256: string | null = null;
  private totalTcpConnections = 0;
  private readonly tcpConnectionsByIp = new Map<string, number>();
  private readonly rawSockets = new Set<net.Socket>();

  constructor(deps: {
    core: CoreContext;
    config: ServerConfig;
    logger: Logger;
    metrics: ServerMetrics;
    registry: TlsConnectionRegistry;
    telemetryBatcher: TelemetryBatcherHandle;
    isMaintenanceMode: () => boolean;
  }) {
    this.core = deps.core;
    this.config = deps.config;
    this.logger = deps.logger;
    this.metrics = deps.metrics;
    this.registry = deps.registry;
    this.telemetryBatcher = deps.telemetryBatcher;
    this.isMaintenanceMode = deps.isMaintenanceMode;
  }

  async start(): Promise<{ host: string; port: number }> {
    if (this.server && this.listeningPort !== null) {
      return { host: this.config.tlsHost, port: this.listeningPort };
    }

    const certPem = fs.readFileSync(this.config.tlsCertPath);
    const keyPem = fs.readFileSync(this.config.tlsKeyPath);

    try {
      const x509 = new crypto.X509Certificate(certPem);
      this.certSubject = x509.subject;
      this.certValidTo = x509.validTo;
      const spkiDer = x509.publicKey.export({ type: 'spki', format: 'der' });
      this.spkiSha256 = crypto.createHash('sha256').update(spkiDer).digest('hex');
    } catch (err) {
      this.logger.warn({ err }, 'Could not parse X509Certificate metadata');
    }

    const tlsOpts: tls.TlsOptions = {
      cert: certPem,
      key: keyPem,
      minVersion: this.config.tlsMinVersion,
      maxVersion: 'TLSv1.3',
      ciphers: AEAD_TLS12_CIPHERS,
      honorCipherOrder: true,
      handshakeTimeout: this.config.tlsHandshakeTimeoutMs,
      // Node OpenSSL TLS 1.3 cipher suites
      ...(typeof tls.DEFAULT_CIPHERS === 'string'
        ? { secureOptions: crypto.constants.SSL_OP_NO_COMPRESSION }
        : {}),
    };

    // Apply explicit TLS 1.3 AEAD ciphersuites when supported by OpenSSL
    const server = tls.createServer(
      { ...tlsOpts, ...({ ciphersuites: AEAD_TLS13_CIPHERSUITES } as Record<string, unknown>) },
      (socket: tls.TLSSocket) => {
        this.onSecureConnection(socket);
      },
    );

    server.maxConnections = this.config.tlsMaxConnections;

    // Enforce global/per-IP TCP caps, connection rate limits & IP blacklists BEFORE OpenSSL TLS handshake!
    server.on('connection', (rawSocket: net.Socket) => {
      const rawIp = rawSocket.remoteAddress ?? '127.0.0.1';
      const clientIp = normalizeIp(rawIp)?.canonical ?? rawIp;

      const currentForIp = this.tcpConnectionsByIp.get(clientIp) ?? 0;
      if (
        this.totalTcpConnections >= this.config.tlsMaxConnections ||
        currentForIp >= this.config.tlsMaxConnectionsPerIp
      ) {
        this.metrics.recordRateLimitHit();
        rawSocket.destroy();
        return;
      }

      if (this.config.rateLimitEnabled) {
        const rl = this.core.rateLimiter.consume(
          `tls:conn:ip:${clientIp}`,
          this.config.rateLimitGlobalRpm,
          60_000,
          1,
        );
        if (!rl.allowed) {
          this.metrics.recordRateLimitHit();
          rawSocket.destroy();
          return;
        }
      }

      const bl = this.core.blacklists.check({ ip: clientIp });
      if (bl.blocked) {
        rawSocket.destroy();
        return;
      }

      this.totalTcpConnections++;
      this.tcpConnectionsByIp.set(clientIp, currentForIp + 1);
      this.rawSockets.add(rawSocket);

      let released = false;
      const release = (): void => {
        if (released) return;
        released = true;
        this.totalTcpConnections = Math.max(0, this.totalTcpConnections - 1);
        const cur = (this.tcpConnectionsByIp.get(clientIp) ?? 1) - 1;
        if (cur <= 0) {
          this.tcpConnectionsByIp.delete(clientIp);
        } else {
          this.tcpConnectionsByIp.set(clientIp, cur);
        }
        this.rawSockets.delete(rawSocket);
      };
      rawSocket.once('close', release);
    });

    server.on('tlsClientError', (err, socket) => {
      this.logger.debug({ err: err.message }, 'TLS handshake rejected');
      if (!socket.destroyed) socket.destroy();
    });

    server.on('error', (err) => {
      this.logger.error({ err }, 'TLS socket server error');
    });

    await new Promise<void>((resolve, reject) => {
      const onErr = (err: Error): void => {
        server.off('listening', onListen);
        reject(err);
      };
      const onListen = (): void => {
        server.off('error', onErr);
        const addr = server.address() as net.AddressInfo | null;
        this.listeningPort = addr ? addr.port : this.config.tlsPort;
        resolve();
      };
      server.once('error', onErr);
      server.once('listening', onListen);
      server.listen(this.config.tlsPort, this.config.tlsHost);
    });

    this.server = server;
    this.logger.info(
      {
        host: this.config.tlsHost,
        port: this.listeningPort,
        minVersion: this.config.tlsMinVersion,
        spkiSha256: this.spkiSha256,
      },
      'TLS 1.3 Protocol v2 socket server listening',
    );

    return { host: this.config.tlsHost, port: this.listeningPort! };
  }

  private onSecureConnection(socket: tls.TLSSocket): void {
    const rawIp = socket.remoteAddress ?? '127.0.0.1';
    const clientIp = normalizeIp(rawIp)?.canonical ?? rawIp;

    // Defensive post-handshake cap & live blacklist recheck (pre-TLS TCP cap & rate limit already ran on 'connection')
    if (
      this.registry.count() >= this.config.tlsMaxConnections ||
      this.registry.countByIp(clientIp) >= this.config.tlsMaxConnectionsPerIp
    ) {
      this.metrics.recordRateLimitHit();
      socket.destroy();
      return;
    }

    // Re-check IP/CIDR blacklist in case IP was added mid-handshake
    const bl = this.core.blacklists.check({ ip: clientIp });
    if (bl.blocked) {
      socket.destroy();
      return;
    }

    const session = new TlsV2ConnectionSession({
      socket,
      clientIp,
      core: this.core,
      config: this.config,
      logger: this.logger,
      metrics: this.metrics,
      registry: this.registry,
      telemetryBatcher: this.telemetryBatcher,
      isMaintenanceMode: this.isMaintenanceMode,
    });
    session.start();
  }

  async stop(): Promise<void> {
    if (!this.server) return;
    const srv = this.server;
    this.server = null;
    this.listeningPort = null;

    // Gracefully notify all active TLS clients with signed SESSION_REVOKED before draining
    this.registry.kickAll('Server shutting down', 'SERVER_SHUTDOWN');

    // Destroy any lingering pre-TLS half-open TCP sockets so server.close() drains promptly
    for (const raw of [...this.rawSockets]) {
      if (!raw.destroyed) raw.destroy();
    }

    await new Promise<void>((resolve) => {
      const forceTimer = setTimeout(() => {
        resolve();
      }, Math.min(3_000, this.config.shutdownTimeoutMs));
      forceTimer.unref();

      srv.close(() => {
        clearTimeout(forceTimer);
        resolve();
      });
    });
  }

  getStatus(): TlsServerStatus {
    const tlsExpected =
      this.config.tlsEnabled && this.config.serverMode !== 'http';
    return {
      enabled: tlsExpected,
      listening: this.server !== null && this.server.listening,
      host: this.config.tlsHost,
      port: this.listeningPort,
      activeConnections: this.registry.count(),
      certSubject: this.certSubject,
      certValidTo: this.certValidTo,
      spkiSha256: this.spkiSha256,
    };
  }
}
