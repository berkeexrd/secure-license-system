import type {
  AppendAuditInput,
  CoreContext,
  Logger,
  ValidationLogInput,
} from '@sls/core';
import type { ServerConfig } from '../config.js';
import type { TelemetryBatcherHandle } from '../types.js';

const MAX_VALIDATION_RING_SIZE = 10_000;
const MAX_AUDIT_QUEUE_SIZE = 2_000;

export class TelemetryBatcher implements TelemetryBatcherHandle {
  private readonly core: CoreContext;
  private readonly config: ServerConfig;
  private readonly logger: Logger;
  private readonly validationQueue: ValidationLogInput[] = [];
  private readonly auditQueue: AppendAuditInput[] = [];
  private timer: NodeJS.Timeout | null = null;

  constructor(deps: {
    core: CoreContext;
    config: ServerConfig;
    logger: Logger;
  }) {
    this.core = deps.core;
    this.config = deps.config;
    this.logger = deps.logger;
  }

  enqueueValidation(entry: ValidationLogInput): void {
    if (this.validationQueue.length >= MAX_VALIDATION_RING_SIZE) {
      // Bounded ring semantics: drop oldest non-critical telemetry sample rather than OOM
      this.validationQueue.shift();
    }
    this.validationQueue.push(entry);
    if (this.validationQueue.length >= this.config.telemetryBatchSize) {
      try {
        this.flush();
      } catch (err) {
        this.logger.warn({ err }, 'Telemetry threshold flush failed');
      }
    }
  }

  enqueueAudit(entry: AppendAuditInput): void {
    if (this.auditQueue.length >= MAX_AUDIT_QUEUE_SIZE) {
      try {
        this.flush();
      } catch (err) {
        this.logger.warn({ err }, 'Audit batch overflow flush failed');
      }
    }
    this.auditQueue.push(entry);
  }

  queueDepth(): number {
    return this.validationQueue.length + this.auditQueue.length;
  }

  private maybeCreateAuditCheckpoint(): boolean {
    const intervalRaw = this.core.telemetryAndSettings.getTypedSetting<number>(
      'audit_checkpoint_interval',
      1000,
    );
    const interval =
      typeof intervalRaw === 'number' && Number.isFinite(intervalRaw) && intervalRaw >= 1
        ? Math.floor(intervalRaw)
        : 1000;

    const headRow = this.core.db
      .prepare('SELECT MAX(sequence) AS max_seq FROM audit_logs')
      .get() as { max_seq: number | null };
    const headSeq = headRow.max_seq ?? 0;
    if (headSeq === 0) return false;

    const cpRow = this.core.db
      .prepare('SELECT MAX(up_to_sequence) AS max_cp FROM audit_checkpoints')
      .get() as { max_cp: number | null };
    const lastCpSeq = cpRow.max_cp ?? 0;

    if (headSeq - lastCpSeq >= interval) {
      const cp = this.core.auditLogs.createCheckpoint();
      return cp !== null;
    }
    return false;
  }

  flush(): { validationsFlushed: number; auditsFlushed: number; checkpointCreated: boolean } {
    let validationsFlushed = 0;
    let auditsFlushed = 0;

    if (this.validationQueue.length > 0) {
      const batch = this.validationQueue.splice(0, this.validationQueue.length);
      validationsFlushed = this.core.telemetryAndSettings.insertValidationLogsBatch(batch);
    }

    if (this.auditQueue.length > 0) {
      const batch = this.auditQueue.splice(0, this.auditQueue.length);
      const inserted = this.core.auditLogs.appendBatch(batch);
      auditsFlushed = inserted.length;
    }

    let checkpointCreated = false;
    try {
      checkpointCreated = this.maybeCreateAuditCheckpoint();
    } catch (err) {
      this.logger.warn({ err }, 'Audit checkpoint creation skipped');
    }

    return { validationsFlushed, auditsFlushed, checkpointCreated };
  }

  start(): void {
    if (this.timer || this.config.telemetryFlushIntervalMs <= 0) return;
    this.timer = setInterval(() => {
      try {
        this.flush();
      } catch (err) {
        this.logger.warn({ err }, 'Scheduled telemetry flush failed');
      }
    }, this.config.telemetryFlushIntervalMs);
    this.timer.unref();
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    try {
      this.flush();
    } catch (err) {
      this.logger.warn({ err }, 'Final shutdown telemetry flush failed');
    }
  }
}
