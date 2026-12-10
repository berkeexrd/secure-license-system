export interface LatencySummary {
  count: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  meanMs: number;
}

export interface PrometheusExtraGauges {
  activeTlsConnections: number;
  hotCacheHitRate: number;
  hotCacheSize: number;
  telemetryQueueDepth: number;
  uptimeSeconds: number;
}

const HTTP_BUCKETS_SEC = [0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5] as const;

class LatencyReservoir {
  private readonly samples: Float64Array;
  private writeIdx = 0;
  private filled = 0;
  private totalCount = 0;
  private sumMs = 0;
  private readonly bucketCounts: Float64Array;

  constructor(capacity = 2048) {
    this.samples = new Float64Array(capacity);
    this.bucketCounts = new Float64Array(HTTP_BUCKETS_SEC.length);
  }

  record(ms: number): void {
    const safeMs = Number.isFinite(ms) && ms >= 0 ? ms : 0;
    this.samples[this.writeIdx] = safeMs;
    this.writeIdx = (this.writeIdx + 1) % this.samples.length;
    if (this.filled < this.samples.length) this.filled++;
    this.totalCount++;
    this.sumMs += safeMs;

    const sec = safeMs / 1000;
    for (let i = 0; i < HTTP_BUCKETS_SEC.length; i++) {
      if (sec <= HTTP_BUCKETS_SEC[i]) {
        this.bucketCounts[i]++;
      }
    }
  }

  summary(): LatencySummary {
    if (this.filled === 0) {
      return { count: 0, p50Ms: 0, p95Ms: 0, p99Ms: 0, meanMs: 0 };
    }
    const copy = Array.from(this.samples.subarray(0, this.filled)).sort((a, b) => a - b);
    const pct = (p: number): number => {
      const idx = Math.min(copy.length - 1, Math.max(0, Math.ceil((p / 100) * copy.length) - 1));
      return Number(copy[idx].toFixed(3));
    };
    return {
      count: this.totalCount,
      p50Ms: pct(50),
      p95Ms: pct(95),
      p99Ms: pct(99),
      meanMs: Number((this.sumMs / Math.max(1, this.totalCount)).toFixed(3)),
    };
  }

  renderHistogram(metricName: string, help: string): string[] {
    const lines = [
      `# HELP ${metricName} ${help}`,
      `# TYPE ${metricName} histogram`,
    ];
    for (let i = 0; i < HTTP_BUCKETS_SEC.length; i++) {
      lines.push(`${metricName}_bucket{le="${HTTP_BUCKETS_SEC[i]}"} ${this.bucketCounts[i]}`);
    }
    lines.push(`${metricName}_bucket{le="+Inf"} ${this.totalCount}`);
    lines.push(`${metricName}_sum ${(this.sumMs / 1000).toFixed(6)}`);
    lines.push(`${metricName}_count ${this.totalCount}`);
    return lines;
  }
}

function escapePromLabel(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
}

const MAX_HTTP_METRIC_SERIES = 500;
const MAX_VALIDATION_METRIC_SERIES = 256;

interface HttpMetricSeries {
  method: string;
  route: string;
  statusClass: string;
  count: number;
}

interface ValidationMetricSeries {
  code: string;
  valid: string;
  count: number;
}

export class ServerMetrics {
  private readonly httpRequests = new Map<string, HttpMetricSeries>();
  private readonly validationOutcomes = new Map<string, ValidationMetricSeries>();
  private readonly httpLatency = new LatencyReservoir(2048);
  private readonly validationLatency = new LatencyReservoir(2048);
  private tlsConnectionsAccepted = 0;
  private tlsConnectionsRevoked = 0;
  private webhookDelivered = 0;
  private webhookFailed = 0;
  private webhookSsrfBlocked = 0;
  private rateLimitHits = 0;

  recordHttpRequest(method: string, route: string, statusCode: number, durationMs: number): void {
    const upperMethod = method.toUpperCase();
    const statusClass = `${Math.floor(statusCode / 100)}xx`;
    let key = JSON.stringify([upperMethod, route, statusClass]);
    let entry = this.httpRequests.get(key);
    if (!entry) {
      if (this.httpRequests.size >= MAX_HTTP_METRIC_SERIES) {
        const overflowRoute = '__other__';
        key = JSON.stringify([upperMethod, overflowRoute, statusClass]);
        entry = this.httpRequests.get(key);
        if (!entry) {
          entry = { method: upperMethod, route: overflowRoute, statusClass, count: 0 };
          this.httpRequests.set(key, entry);
        }
      } else {
        entry = { method: upperMethod, route, statusClass, count: 0 };
        this.httpRequests.set(key, entry);
      }
    }
    entry.count++;
    this.httpLatency.record(durationMs);
  }

  recordValidation(code: string, valid: boolean, durationMs: number): void {
    const validStr = valid ? 'true' : 'false';
    let key = JSON.stringify([code, validStr]);
    let entry = this.validationOutcomes.get(key);
    if (!entry) {
      if (this.validationOutcomes.size >= MAX_VALIDATION_METRIC_SERIES) {
        const overflowCode = '__other__';
        key = JSON.stringify([overflowCode, validStr]);
        entry = this.validationOutcomes.get(key);
        if (!entry) {
          entry = { code: overflowCode, valid: validStr, count: 0 };
          this.validationOutcomes.set(key, entry);
        }
      } else {
        entry = { code, valid: validStr, count: 0 };
        this.validationOutcomes.set(key, entry);
      }
    }
    entry.count++;
    this.validationLatency.record(durationMs);
  }

  recordRateLimitHit(): void {
    this.rateLimitHits++;
  }

  recordTlsAccepted(): void {
    this.tlsConnectionsAccepted++;
  }

  recordTlsRevoked(): void {
    this.tlsConnectionsRevoked++;
  }

  recordWebhookOutcome(outcome: 'delivered' | 'failed' | 'ssrf_blocked'): void {
    if (outcome === 'delivered') this.webhookDelivered++;
    else if (outcome === 'ssrf_blocked') this.webhookSsrfBlocked++;
    else this.webhookFailed++;
  }

  getHttpLatencySummary(): LatencySummary {
    return this.httpLatency.summary();
  }

  getValidationLatencySummary(): LatencySummary {
    return this.validationLatency.summary();
  }

  renderPrometheusText(extra: PrometheusExtraGauges): string {
    const mem = process.memoryUsage();
    const lines: string[] = [
      '# HELP sls_process_uptime_seconds Server process uptime in seconds',
      '# TYPE sls_process_uptime_seconds gauge',
      `sls_process_uptime_seconds ${extra.uptimeSeconds.toFixed(2)}`,
      '# HELP sls_process_resident_memory_bytes Resident set size in bytes',
      '# TYPE sls_process_resident_memory_bytes gauge',
      `sls_process_resident_memory_bytes ${mem.rss}`,
      '# HELP sls_process_heap_used_bytes V8 heap used in bytes',
      '# TYPE sls_process_heap_used_bytes gauge',
      `sls_process_heap_used_bytes ${mem.heapUsed}`,
      '# HELP sls_tls_connections_active Current active TLS v2 socket connections',
      '# TYPE sls_tls_connections_active gauge',
      `sls_tls_connections_active ${extra.activeTlsConnections}`,
      '# HELP sls_tls_connections_accepted_total Total accepted TLS v2 socket connections',
      '# TYPE sls_tls_connections_accepted_total counter',
      `sls_tls_connections_accepted_total ${this.tlsConnectionsAccepted}`,
      '# HELP sls_tls_connections_revoked_total Total TLS v2 connections forcibly revoked',
      '# TYPE sls_tls_connections_revoked_total counter',
      `sls_tls_connections_revoked_total ${this.tlsConnectionsRevoked}`,
      '# HELP sls_hot_cache_hit_rate Hot LRU cache hit ratio',
      '# TYPE sls_hot_cache_hit_rate gauge',
      `sls_hot_cache_hit_rate ${extra.hotCacheHitRate.toFixed(4)}`,
      '# HELP sls_hot_cache_entries Current hot LRU cache entries',
      '# TYPE sls_hot_cache_entries gauge',
      `sls_hot_cache_entries ${extra.hotCacheSize}`,
      '# HELP sls_telemetry_queue_depth Pending validation telemetry log entries in ring buffer',
      '# TYPE sls_telemetry_queue_depth gauge',
      `sls_telemetry_queue_depth ${extra.telemetryQueueDepth}`,
      '# HELP sls_rate_limit_hits_total Total requests rejected by rate limiters',
      '# TYPE sls_rate_limit_hits_total counter',
      `sls_rate_limit_hits_total ${this.rateLimitHits}`,
      '# HELP sls_webhooks_delivered_total Total webhooks delivered successfully',
      '# TYPE sls_webhooks_delivered_total counter',
      `sls_webhooks_delivered_total ${this.webhookDelivered}`,
      '# HELP sls_webhooks_failed_total Total failed webhook delivery attempts',
      '# TYPE sls_webhooks_failed_total counter',
      `sls_webhooks_failed_total ${this.webhookFailed}`,
      '# HELP sls_webhooks_ssrf_blocked_total Total webhook requests blocked by SSRF policy',
      '# TYPE sls_webhooks_ssrf_blocked_total counter',
      `sls_webhooks_ssrf_blocked_total ${this.webhookSsrfBlocked}`,
    ];

    lines.push(
      '# HELP sls_http_requests_total Total HTTP requests processed',
      '# TYPE sls_http_requests_total counter',
    );
    for (const entry of this.httpRequests.values()) {
      lines.push(
        `sls_http_requests_total{method="${escapePromLabel(entry.method)}",route="${escapePromLabel(entry.route)}",status="${escapePromLabel(entry.statusClass)}"} ${entry.count}`,
      );
    }

    lines.push(
      '# HELP sls_validations_total Total license validation evaluations by internal code',
      '# TYPE sls_validations_total counter',
    );
    for (const entry of this.validationOutcomes.values()) {
      lines.push(
        `sls_validations_total{code="${escapePromLabel(entry.code)}",valid="${entry.valid}"} ${entry.count}`,
      );
    }

    lines.push(
      ...this.httpLatency.renderHistogram(
        'sls_http_request_duration_seconds',
        'HTTP request latency distribution in seconds',
      ),
    );
    lines.push(
      ...this.validationLatency.renderHistogram(
        'sls_validation_duration_seconds',
        'License validation hot-path latency distribution in seconds',
      ),
    );

    return `${lines.join('\n')}\n`;
  }
}
