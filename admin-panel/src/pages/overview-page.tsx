import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Database,
  FolderLock,
  Gauge,
  KeyRound,
  Pause,
  Play,
  Radio,
  RefreshCw,
  Server,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import { apiRequest, ApiError } from '@/lib/api';
import { useI18n } from '@/i18n';
import { useSse } from '@/contexts/sse-context';
import {
  formatBytes,
  formatDateTime,
  formatDurationSeconds,
  formatNumber,
  truncateMiddle,
} from '@/lib/format';
import { PageHeader } from '@/components/layout/page-header';
import { SpotlightCard } from '@/components/21st/spotlight-card';
import { Sparkline } from '@/components/21st/sparkline';
import { ChartCard } from '@/components/ui/chart-card';
import { StatusBadge } from '@/components/ui/status-badge';
import { mapDomainStatusToVariant } from '@/components/ui/status-helpers';
import { Button } from '@/components/ui/button';
import { CopyButton } from '@/components/ui/copy-button';
import type {
  DashboardChartData,
  DashboardChartRange,
  DashboardChartType,
  DashboardOverviewData,
  SystemStatusData,
} from '@/types/api';

const CHART_TYPES: DashboardChartType[] = ['validations', 'downloads', 'security', 'licenses'];
const CHART_RANGES: DashboardChartRange[] = ['24h', '7d', '30d'];

export function OverviewPage() {
  const { t, locale } = useI18n();
  const { connectionState, events, paused, setPaused, clearEvents } = useSse();

  const [overview, setOverview] = useState<DashboardOverviewData | null>(null);
  const [sysStatus, setSysStatus] = useState<SystemStatusData | null>(null);
  const [kpiValidations24h, setKpiValidations24h] = useState<DashboardChartData | null>(null);
  const [chartType, setChartType] = useState<DashboardChartType>('validations');
  const [chartRange, setChartRange] = useState<DashboardChartRange>('7d');
  const [chartData, setChartData] = useState<DashboardChartData | null>(null);
  const [loading, setLoading] = useState(true);
  const [chartLoading, setChartLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadCore = useCallback(
    async (fresh = false) => {
      setLoading(true);
      setError(null);
      try {
        const [ovRes, stRes, val24Res] = await Promise.all([
          apiRequest<DashboardOverviewData>('/api/v1/admin/dashboard/overview', {
            query: fresh ? { fresh: true } : undefined,
          }),
          apiRequest<SystemStatusData>('/api/v1/admin/dashboard/system-status'),
          apiRequest<DashboardChartData>('/api/v1/admin/dashboard/charts/validations', {
            query: { range: '24h' },
          }).catch(() => null),
        ]);
        setOverview(ovRes.data);
        setSysStatus(stRes.data);
        if (val24Res) {
          setKpiValidations24h(val24Res.data);
        }
      } catch (err) {
        setError(err instanceof ApiError ? err.message : t('errors.network'));
      } finally {
        setLoading(false);
      }
    },
    [t],
  );

  const loadChart = useCallback(async (type: DashboardChartType, range: DashboardChartRange) => {
    setChartLoading(true);
    try {
      const res = await apiRequest<DashboardChartData>(
        `/api/v1/admin/dashboard/charts/${type}`,
        { query: { range } },
      );
      setChartData(res.data);
    } catch {
      setChartData({ type, range, buckets: [] });
    } finally {
      setChartLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadCore(false);
  }, [loadCore]);

  useEffect(() => {
    void loadChart(chartType, chartRange);
  }, [chartType, chartRange, loadChart]);

  const sparkValues =
    kpiValidations24h?.buckets.map((b) => b.total) ?? [0, 0, 0, 0, 0, 0];
  const failedSparkValues =
    kpiValidations24h?.buckets.map((b) => b.failed ?? 0) ?? [0, 0];

  const chartTypeLabels: Record<DashboardChartType, string> = {
    validations: t('overview.charts.validations'),
    downloads: t('overview.charts.downloads'),
    security: t('overview.charts.security'),
    licenses: t('overview.charts.licenses'),
  };

  return (
    <div className="min-w-0 space-y-6">
      <PageHeader
        title={t('overview.title')}
        subtitle={t('overview.subtitle')}
        actions={
          <>
            {overview?.maintenanceMode ? (
              <StatusBadge variant="warning" label={t('overview.maintenanceActive')} live />
            ) : null}
            <Button
              type="button"
              variant="outline"
              size="sm"
              loading={loading}
              onClick={() => {
                void loadCore(true);
                void loadChart(chartType, chartRange);
              }}
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t('common.refresh')}</span>
            </Button>
          </>
        }
      />

      {error ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-status-danger-border bg-status-danger-bg px-4 py-3 text-xs text-status-danger-fg"
        >
          <span>{error}</span>
          <Button type="button" variant="outline" size="sm" onClick={() => void loadCore(true)}>
            {t('common.retry')}
          </Button>
        </div>
      ) : null}

      {/* Bento KPI Grid */}
      <section aria-label={t('overview.kpi.sectionLabel')} className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3">
        <SpotlightCard className="p-4">
          <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
            <span>{t('overview.kpi.validations24h')}</span>
            <Activity className="h-4 w-4 text-subtle-foreground" aria-hidden="true" />
          </div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="font-mono text-2xl font-semibold tabular-nums text-foreground">
              {overview ? formatNumber(overview.validations24h, locale) : '—'}
            </span>
            <span className="font-mono text-xs tabular-nums text-status-danger-fg">
              {overview
                ? t('overview.kpi.failed24h', { count: overview.failedValidations24h })
                : ''}
            </span>
          </div>
          <div className="mt-3">
            <Sparkline values={sparkValues} variant="area" strokeColor="var(--chart-2)" />
          </div>
        </SpotlightCard>

        <SpotlightCard className="p-4">
          <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
            <span>{t('overview.kpi.activeLicenses')}</span>
            <KeyRound className="h-4 w-4 text-subtle-foreground" aria-hidden="true" />
          </div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="font-mono text-2xl font-semibold tabular-nums text-foreground">
              {overview ? formatNumber(overview.activeLicenses, locale) : '—'}
            </span>
            <span className="font-mono text-xs tabular-nums text-muted-foreground">
              / {overview ? formatNumber(overview.totalLicenses, locale) : '—'}
            </span>
          </div>
          <div className="mt-3 flex items-center justify-between text-xs text-subtle-foreground">
            <span>
              {overview
                ? t('overview.kpi.expiringSoon', { count: overview.expiringSoon30d })
                : ''}
            </span>
            <span className="font-mono tabular-nums">
              {overview ? t('overview.kpi.products', { count: overview.totalProducts }) : ''}
            </span>
          </div>
        </SpotlightCard>

        <SpotlightCard className="p-4">
          <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
            <span>{t('overview.kpi.liveSeats')}</span>
            <Server className="h-4 w-4 text-subtle-foreground" aria-hidden="true" />
          </div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="font-mono text-2xl font-semibold tabular-nums text-foreground">
              {overview ? formatNumber(overview.activeLeases, locale) : '—'}
            </span>
            <span className="font-mono text-xs tabular-nums text-status-info-fg">
              {overview
                ? t('overview.kpi.tlsConnections', { count: overview.activeTlsConnections })
                : ''}
            </span>
          </div>
          <div className="mt-3 flex items-center justify-between text-xs text-subtle-foreground">
            <span>
              {overview
                ? t('overview.kpi.activeMachines', { count: overview.activeMachines })
                : ''}
            </span>
            <span className="font-mono tabular-nums">
              {overview ? t('overview.kpi.totalUsers', { count: overview.totalUsers }) : ''}
            </span>
          </div>
        </SpotlightCard>

        <SpotlightCard className="p-4">
          <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
            <span>{t('overview.kpi.p95Latency')}</span>
            <Gauge className="h-4 w-4 text-subtle-foreground" aria-hidden="true" />
          </div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="font-mono text-2xl font-semibold tabular-nums text-foreground">
              {overview ? `${overview.validationLatency.p95Ms.toFixed(2)} ms` : '—'}
            </span>
            <span className="font-mono text-xs tabular-nums text-muted-foreground">
              p50: {overview ? `${overview.validationLatency.p50Ms.toFixed(2)} ms` : '—'}
            </span>
          </div>
          <div className="mt-3 flex items-center justify-between text-xs text-subtle-foreground">
            <span>
              {overview
                ? t('overview.kpi.httpP95', { ms: overview.httpLatency.p95Ms.toFixed(2) })
                : ''}
            </span>
            <span className="font-mono tabular-nums">
              {overview
                ? t('overview.kpi.samples', { count: overview.validationLatency.count })
                : ''}
            </span>
          </div>
        </SpotlightCard>

        <SpotlightCard className="p-4">
          <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
            <span>{t('overview.kpi.anomalies')}</span>
            <ShieldAlert className="h-4 w-4 text-subtle-foreground" aria-hidden="true" />
          </div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="font-mono text-2xl font-semibold tabular-nums text-foreground">
              {overview ? formatNumber(overview.unresolvedAnomalies, locale) : '—'}
            </span>
            <StatusBadge
              variant={
                (overview?.unresolvedAnomalies ?? 0) > 0 ? 'danger' : 'success'
              }
              label={
                (overview?.unresolvedAnomalies ?? 0) > 0
                  ? t('status.unresolved')
                  : t('status.healthy')
              }
            />
          </div>
          <div className="mt-3">
            <Sparkline
              values={failedSparkValues}
              variant="bars"
              strokeColor="var(--chart-5)"
            />
          </div>
        </SpotlightCard>

        <SpotlightCard className="p-4">
          <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
            <span>{t('overview.kpi.vaultFiles')}</span>
            <FolderLock className="h-4 w-4 text-subtle-foreground" aria-hidden="true" />
          </div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="font-mono text-2xl font-semibold tabular-nums text-foreground">
              {overview ? formatNumber(overview.totalFiles, locale) : '—'}
            </span>
            <span className="font-mono text-xs text-muted-foreground">AES-256-GCM</span>
          </div>
          <div className="mt-3 flex items-center justify-between text-xs text-subtle-foreground">
            <span>{sysStatus ? `Node ${sysStatus.nodeVersion}` : ''}</span>
            <span className="font-mono tabular-nums">
              {sysStatus ? `v${sysStatus.version}` : ''}
            </span>
          </div>
        </SpotlightCard>
      </section>

      {/* Main Analytics + System Health */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="min-w-0 lg:col-span-8">
          <ChartCard
            title={`${t('overview.charts.title')} — ${chartTypeLabels[chartType]}`}
            data={chartData?.buckets ?? []}
            chartStyle={chartType === 'security' ? 'bar' : 'area'}
            loading={chartLoading}
            headerControls={
              <div className="flex flex-wrap items-center gap-1.5">
                <div className="inline-flex rounded-md border border-border bg-muted p-0.5">
                  {CHART_TYPES.map((type) => (
                    <button
                      key={type}
                      type="button"
                      onClick={() => setChartType(type)}
                      className={`rounded px-2 py-1 text-[11px] font-medium transition-colors ${
                        chartType === type
                          ? 'bg-card text-foreground'
                          : 'text-muted-foreground hover:text-foreground'
                      }`}
                    >
                      {chartTypeLabels[type]}
                    </button>
                  ))}
                </div>
                <div className="inline-flex rounded-md border border-border bg-muted p-0.5 font-mono">
                  {CHART_RANGES.map((range) => (
                    <button
                      key={range}
                      type="button"
                      onClick={() => setChartRange(range)}
                      className={`rounded px-2 py-1 text-[11px] font-medium transition-colors ${
                        chartRange === range
                          ? 'bg-card text-foreground'
                          : 'text-muted-foreground hover:text-foreground'
                      }`}
                    >
                      {range}
                    </button>
                  ))}
                </div>
              </div>
            }
          />
        </div>

        {/* System Status Card */}
        <SpotlightCard className="p-4 sm:p-5 lg:col-span-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
              <Database className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
              <span>{t('overview.system.title')}</span>
            </h3>
            {sysStatus ? (
              <StatusBadge
                variant={mapDomainStatusToVariant(sysStatus.status)}
                label={sysStatus.status === 'healthy' ? t('status.healthy') : t('status.degraded')}
              />
            ) : null}
          </div>

          <dl className="mt-4 space-y-2.5 text-xs">
            <div className="flex items-center justify-between gap-2 border-b border-border pb-2">
              <dt className="text-muted-foreground">{t('overview.system.dbSize')}</dt>
              <dd className="font-mono tabular-nums text-foreground">
                {sysStatus
                  ? `${formatBytes(sysStatus.database.dbBytes)} / WAL ${formatBytes(sysStatus.database.walBytes)}`
                  : '—'}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-2 border-b border-border pb-2">
              <dt className="text-muted-foreground">{t('overview.system.memory')}</dt>
              <dd className="font-mono tabular-nums text-foreground">
                {sysStatus
                  ? `${formatBytes(sysStatus.memory.heapUsedBytes)} / ${formatBytes(sysStatus.memory.rssBytes)}`
                  : '—'}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-2 border-b border-border pb-2">
              <dt className="text-muted-foreground">{t('overview.system.disk')}</dt>
              <dd className="font-mono tabular-nums text-foreground">
                {sysStatus?.disk
                  ? `${sysStatus.disk.usedPercent.toFixed(1)}% (${t('overview.system.diskFree', { free: formatBytes(sysStatus.disk.freeBytes) })})`
                  : '—'}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-2 border-b border-border pb-2">
              <dt className="text-muted-foreground">{t('overview.system.tls')}</dt>
              <dd className="font-mono tabular-nums text-foreground">
                {sysStatus
                  ? sysStatus.tls.enabled
                    ? `${sysStatus.tls.listening ? t('common.on') : t('common.off')} :${sysStatus.tls.port ?? '—'} (${sysStatus.tls.activeConnections})`
                    : t('common.disabled')
                  : '—'}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-2 border-b border-border pb-2">
              <dt className="text-muted-foreground">{t('overview.system.signingKid')}</dt>
              <dd className="flex items-center gap-1.5 font-mono text-foreground">
                <span>
                  {sysStatus?.activeSigningKid
                    ? truncateMiddle(sysStatus.activeSigningKid, 8, 6)
                    : '—'}
                </span>
                {sysStatus?.activeSigningKid ? (
                  <CopyButton value={sysStatus.activeSigningKid} />
                ) : null}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-2 border-b border-border pb-2">
              <dt className="text-muted-foreground">{t('overview.system.cacheHit')}</dt>
              <dd className="font-mono tabular-nums text-foreground">
                {sysStatus
                  ? `${(sysStatus.hotCache.licenses.hitRate * 100).toFixed(1)}% (${sysStatus.hotCache.licenses.size}/${sysStatus.hotCache.licenses.maxEntries})`
                  : '—'}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-2">
              <dt className="text-muted-foreground">{t('overview.system.uptime')}</dt>
              <dd className="font-mono tabular-nums text-foreground">
                {sysStatus
                  ? `${formatDurationSeconds(sysStatus.uptimeSec)} · ${sysStatus.realtimeSseClients} SSE`
                  : '—'}
              </dd>
            </div>
          </dl>
        </SpotlightCard>
      </div>

      {/* Live SSE Realtime Stream Feed */}
      <SpotlightCard data-testid="live-sse-feed" className="p-4 sm:p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <Radio className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-foreground">{t('overview.feed.title')}</h3>
            <StatusBadge
              variant={
                connectionState === 'connected'
                  ? 'success'
                  : connectionState === 'connecting'
                    ? 'warning'
                    : 'neutral'
              }
              label={
                connectionState === 'connected'
                  ? t('auth.sseConnected')
                  : connectionState === 'connecting'
                    ? t('auth.sseConnecting')
                    : t('auth.sseDisconnected')
              }
              pulse={connectionState === 'connected'}
              live
            />
          </div>
          <div className="flex items-center gap-1.5">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setPaused(!paused)}
            >
              {paused ? (
                <>
                  <Play className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{t('overview.feed.resume')}</span>
                </>
              ) : (
                <>
                  <Pause className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{t('overview.feed.pause')}</span>
                </>
              )}
            </Button>
            <Button type="button" variant="outline" size="sm" onClick={clearEvents}>
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t('overview.feed.clear')}</span>
            </Button>
          </div>
        </div>

        <div role="list" className="mt-4 max-h-[280px] space-y-1.5 overflow-y-auto pr-1">
          {events.length === 0 ? (
            <div className="flex items-center justify-center gap-2 rounded-md border border-dashed border-border py-8 text-xs text-muted-foreground">
              <AlertTriangle className="h-3.5 w-3.5 opacity-60" aria-hidden="true" />
              <span>{t('overview.feed.empty')}</span>
            </div>
          ) : (
            events.map((ev) => {
              const variant =
                ev.event === 'anomaly' || ev.event === 'kill_switch' || ev.event === 'disconnected'
                  ? 'danger'
                  : ev.event === 'connected'
                    ? 'success'
                    : ev.event === 'revocation' || ev.event === 'blacklist'
                      ? 'warning'
                      : 'info';
              return (
                <div
                  key={ev.id}
                  role="listitem"
                  data-event-id={ev.id}
                  className="flex flex-col gap-1.5 rounded-md border border-border bg-background px-3 py-2 text-xs sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="flex min-w-0 items-center gap-2">
                    <StatusBadge variant={variant} label={ev.event} />
                    <span className="truncate font-mono text-[11px] text-foreground">
                      {JSON.stringify(ev.payload)}
                    </span>
                  </div>
                  <span className="shrink-0 font-mono text-[11px] tabular-nums text-subtle-foreground">
                    {formatDateTime(ev.receivedAt, locale)}
                  </span>
                </div>
              );
            })
          )}
        </div>
      </SpotlightCard>
    </div>
  );
}
