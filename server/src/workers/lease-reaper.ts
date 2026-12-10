import type { CoreContext, Logger } from '@sls/core';
import type { ServerConfig } from '../config.js';
import type { LeaseReaperHandle, TlsRegistryHandle } from '../types.js';

export class LeaseReaperWorker implements LeaseReaperHandle {
  private readonly core: CoreContext;
  private readonly config: ServerConfig;
  private readonly logger: Logger;
  private readonly liveRegistry: TlsRegistryHandle;
  private timer: NodeJS.Timeout | null = null;

  constructor(deps: {
    core: CoreContext;
    config: ServerConfig;
    logger: Logger;
    liveRegistry: TlsRegistryHandle;
  }) {
    this.core = deps.core;
    this.config = deps.config;
    this.logger = deps.logger;
    this.liveRegistry = deps.liveRegistry;
  }

  start(): void {
    if (this.timer || this.config.leaseReaperIntervalMs <= 0) return;
    this.timer = setInterval(() => {
      try {
        const res = this.runOnce();
        if (res.reapedLeases > 0 || res.kickedSockets > 0 || res.purgedNonces > 0) {
          this.logger.info(res, 'Dead-lease reaper cycle completed');
        }
      } catch (err) {
        this.logger.warn({ err }, 'Dead-lease reaper cycle failed');
      }
    }, this.config.leaseReaperIntervalMs);
    this.timer.unref();
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  runOnce(nowMs: number = Date.now()): {
    reapedLeases: number;
    deactivatedMachines: number;
    markedDeadMachines: number;
    purgedNonces: number;
    kickedSockets: number;
  } {
    const reaped = this.core.machinesAndLeases.reapDeadLeases(nowMs);
    const purgedNonces = this.core.nonceStore.purgeExpired(nowMs);
    const kickedSockets = this.liveRegistry.sweepDeadLeases(nowMs);

    return {
      reapedLeases: reaped.reapedLeases,
      deactivatedMachines: reaped.deactivatedMachines,
      markedDeadMachines: reaped.markedDeadMachines,
      purgedNonces,
      kickedSockets,
    };
  }
}
