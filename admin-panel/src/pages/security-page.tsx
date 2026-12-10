import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { useSearchParams } from 'react-router-dom';
import type { ColumnDef } from '@tanstack/react-table';
import { toast } from 'sonner';
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Download,
  FileCheck2,
  Plus,
  ShieldCheck,
  Stamp,
  Trash2,
} from 'lucide-react';
import { apiDownloadBlob, apiRequest, ApiError, triggerBrowserDownload } from '@/lib/api';
import { useAuth } from '@/contexts/auth-context';
import { useI18n } from '@/i18n';
import { rbac } from '@/lib/rbac';
import { formatDateTime, truncateMiddle } from '@/lib/format';
import { resolveSecurityTab, type SecurityTab } from '@/lib/form-guards';
import { PageHeader } from '@/components/layout/page-header';
import { ShimmerButton } from '@/components/21st/shimmer-button';
import { Button } from '@/components/ui/button';
import { Input, Label, SelectNative } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { ConfirmDialog, Modal } from '@/components/ui/dialog';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { StatusBadge } from '@/components/ui/status-badge';
import { mapDomainStatusToVariant, translateDomainStatus } from '@/components/ui/status-helpers';
import { CopyButton } from '@/components/ui/copy-button';
import { DataTable, type ActiveFilterChip } from '@/components/ui/data-table';
import type {
  AnomalyAlertRecord,
  AnomalyRule,
  AuditChainVerifyResult,
  AuditCheckpointRecord,
  AuditLogRecord,
  BlacklistRecord,
  BlacklistType,
  PaginationMeta,
  ProductRecord,
  Severity,
} from '@/types/api';

const BLACKLIST_TYPES: BlacklistType[] = [
  'ip',
  'cidr',
  'asn',
  'hwid',
  'component_hash',
  'user_id',
  'email_hash',
  'key_prefix',
  'username',
];

const ANOMALY_RULES: AnomalyRule[] = [
  'IP_HOPPING',
  'KEY_SHARING_SUSPECTED',
  'BRUTE_FORCE_BURST',
  'REPLAY_SPIKE',
  'GEO_ASN_JUMP',
];

const SEVERITIES: Severity[] = ['low', 'medium', 'high', 'critical'];

export function SecurityPage() {
  const { user } = useAuth();
  const { t, locale } = useI18n();
  const [searchParams, setSearchParams] = useSearchParams();

  const canViewAudit = rbac.canViewAuditLogs(user?.role);
  const canCheckpoint = rbac.canCreateAuditCheckpoint(user?.role);
  const canResolveAnomaly = rbac.canResolveAnomalies(user?.role);
  const canManageBlacklist = rbac.canManageBlacklists(user?.role);

  const [activeTab, setActiveTab] = useState<SecurityTab>(() =>
    resolveSecurityTab(searchParams.get('tab'), canViewAudit),
  );
  const effectiveTab = resolveSecurityTab(activeTab, canViewAudit);

  // Sync ?tab= changes safely against allowed tabs (M4-B10)
  useEffect(() => {
    const requested = searchParams.get('tab');
    if (requested) {
      setActiveTab(resolveSecurityTab(requested, canViewAudit));
    }
  }, [searchParams, canViewAudit]);

  const [products, setProducts] = useState<ProductRecord[]>([]);

  // Audit logs state
  const [auditLogs, setAuditLogs] = useState<AuditLogRecord[]>([]);
  const [auditMeta, setAuditMeta] = useState<PaginationMeta | undefined>();
  const [auditPage, setAuditPage] = useState(1);
  const [auditSort, setAuditSort] = useState('sequence');
  const [auditOrder, setAuditOrder] = useState<'asc' | 'desc'>('desc');
  const [auditSeverity, setAuditSeverity] = useState('');
  const [auditActionFilter, setAuditActionFilter] = useState('');
  const [loadingAudit, setLoadingAudit] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [verifyResult, setVerifyResult] = useState<AuditChainVerifyResult | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [checkpointing, setCheckpointing] = useState(false);
  const [selectedAudit, setSelectedAudit] = useState<AuditLogRecord | null>(null);

  // Anomalies state
  const [anomalies, setAnomalies] = useState<AnomalyAlertRecord[]>([]);
  const [anomMeta, setAnomMeta] = useState<PaginationMeta | undefined>();
  const [anomPage, setAnomPage] = useState(1);
  const [anomSort, setAnomSort] = useState('createdAt');
  const [anomOrder, setAnomOrder] = useState<'asc' | 'desc'>('desc');
  const [anomRule, setAnomRule] = useState('');
  const [anomSeverity, setAnomSeverity] = useState('');
  const [anomUnresolvedOnly, setAnomUnresolvedOnly] = useState(false);
  const [loadingAnom, setLoadingAnom] = useState(false);
  const [anomError, setAnomError] = useState<string | null>(null);

  // Blacklists state
  const [blacklists, setBlacklists] = useState<BlacklistRecord[]>([]);
  const [blMeta, setBlMeta] = useState<PaginationMeta | undefined>();
  const [blPage, setBlPage] = useState(1);
  const [blSort, setBlSort] = useState('createdAt');
  const [blOrder, setBlOrder] = useState<'asc' | 'desc'>('desc');
  const [blTypeFilter, setBlTypeFilter] = useState('');
  const [loadingBl, setLoadingBl] = useState(false);
  const [blError, setBlError] = useState<string | null>(null);

  // Add / Delete blacklist modal
  const [blModalOpen, setBlModalOpen] = useState(false);
  const [blType, setBlType] = useState<BlacklistType>('ip');
  const [blValue, setBlValue] = useState('');
  const [blProductId, setBlProductId] = useState('');
  const [blReason, setBlReason] = useState('');
  const [blExpiresHours, setBlExpiresHours] = useState('');
  const [savingBl, setSavingBl] = useState(false);
  const [deleteBlTarget, setDeleteBlTarget] = useState<BlacklistRecord | null>(null);

  useEffect(() => {
    void apiRequest<ProductRecord[]>('/api/v1/admin/products', { query: { page: 1, limit: 200 } })
      .then((res) => setProducts(res.data))
      .catch(() => undefined);
  }, []);

  const loadAudit = useCallback(async () => {
    if (!canViewAudit) return;
    setLoadingAudit(true);
    setAuditError(null);
    try {
      const res = await apiRequest<AuditLogRecord[]>('/api/v1/admin/audit-logs', {
        query: {
          page: auditPage,
          limit: 25,
          sort: auditSort,
          order: auditOrder,
          severity: auditSeverity || undefined,
          action: auditActionFilter.trim() || undefined,
        },
      });
      setAuditLogs(res.data);
      setAuditMeta(res.meta);
    } catch (err) {
      setAuditError(err instanceof ApiError ? err.message : t('errors.network'));
    } finally {
      setLoadingAudit(false);
    }
  }, [canViewAudit, auditPage, auditSort, auditOrder, auditSeverity, auditActionFilter, t]);

  const loadAnomalies = useCallback(async () => {
    setLoadingAnom(true);
    setAnomError(null);
    try {
      const res = await apiRequest<AnomalyAlertRecord[]>('/api/v1/admin/anomalies', {
        query: {
          page: anomPage,
          limit: 25,
          sort: anomSort,
          order: anomOrder,
          rule: anomRule || undefined,
          severity: anomSeverity || undefined,
          unresolvedOnly: anomUnresolvedOnly || undefined,
        },
      });
      setAnomalies(res.data);
      setAnomMeta(res.meta);
    } catch (err) {
      setAnomError(err instanceof ApiError ? err.message : t('errors.network'));
    } finally {
      setLoadingAnom(false);
    }
  }, [anomPage, anomSort, anomOrder, anomRule, anomSeverity, anomUnresolvedOnly, t]);

  const loadBlacklists = useCallback(async () => {
    setLoadingBl(true);
    setBlError(null);
    try {
      const res = await apiRequest<BlacklistRecord[]>('/api/v1/admin/blacklists', {
        query: {
          page: blPage,
          limit: 25,
          sort: blSort,
          order: blOrder,
          type: blTypeFilter || undefined,
        },
      });
      setBlacklists(res.data);
      setBlMeta(res.meta);
    } catch (err) {
      setBlError(err instanceof ApiError ? err.message : t('errors.network'));
    } finally {
      setLoadingBl(false);
    }
  }, [blPage, blSort, blOrder, blTypeFilter, t]);

  useEffect(() => {
    if (canViewAudit) void loadAudit();
  }, [canViewAudit, loadAudit]);

  useEffect(() => {
    void loadAnomalies();
  }, [loadAnomalies]);

  useEffect(() => {
    void loadBlacklists();
  }, [loadBlacklists]);

  const handleVerifyChain = useCallback(async () => {
    if (!canViewAudit) return;
    setVerifying(true);
    try {
      const res = await apiRequest<AuditChainVerifyResult>('/api/v1/admin/audit-logs/verify');
      setVerifyResult(res.data);
      if (res.data.valid) {
        toast.success(`Audit chain VALID (${res.data.checkedCount} entries verified)`);
      } else {
        toast.error(`Audit chain TAMPERED at sequence #${res.data.firstBrokenSequence}`);
      }
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setVerifying(false);
    }
  }, [canViewAudit, t]);

  useEffect(() => {
    if (searchParams.get('verify') === '1' && canViewAudit) {
      setActiveTab('audit');
      void handleVerifyChain();
      searchParams.delete('verify');
      setSearchParams(searchParams, { replace: true });
    }
  }, [searchParams, setSearchParams, canViewAudit, handleVerifyChain]);

  const handleCreateCheckpoint = async () => {
    setCheckpointing(true);
    try {
      const res = await apiRequest<AuditCheckpointRecord | null>(
        '/api/v1/admin/audit-logs/checkpoint',
        { method: 'POST', body: {} },
      );
      if (res.data) {
        toast.success(`Signed Ed25519 checkpoint created up to #${res.data.upToSequence}`);
      } else {
        toast.info('No new audit entries since last checkpoint');
      }
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setCheckpointing(false);
    }
  };

  const handleExportAudit = async () => {
    try {
      const { blob, filename } = await apiDownloadBlob('/api/v1/admin/audit-logs/export');
      triggerBrowserDownload(blob, filename ?? 'audit-proof.jsonl');
      toast.success('Tamper-evident JSONL proof exported');
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    }
  };

  const handleResolveAnomaly = useCallback(
    async (id: string) => {
      try {
        await apiRequest(`/api/v1/admin/anomalies/${id}/resolve`, { method: 'POST', body: {} });
        toast.success('Anomaly marked resolved');
        void loadAnomalies();
      } catch (err) {
        toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
      }
    },
    [loadAnomalies, t],
  );

  const handleAddBlacklist = async (e: FormEvent) => {
    e.preventDefault();
    setSavingBl(true);
    try {
      const expiresAt =
        blExpiresHours.trim() && Number(blExpiresHours) > 0
          ? new Date(Date.now() + Number(blExpiresHours) * 3600 * 1000).toISOString()
          : undefined;
      await apiRequest('/api/v1/admin/blacklists', {
        method: 'POST',
        body: {
          type: blType,
          value: blValue.trim(),
          productId: blProductId || null,
          reason: blReason.trim() || undefined,
          expiresAt,
        },
      });
      toast.success('Blacklist rule created');
      setBlModalOpen(false);
      setBlValue('');
      setBlReason('');
      setBlExpiresHours('');
      void loadBlacklists();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setSavingBl(false);
    }
  };

  const handleDeleteBlacklist = async () => {
    if (!deleteBlTarget) return;
    setSavingBl(true);
    try {
      await apiRequest(`/api/v1/admin/blacklists/${deleteBlTarget.id}`, { method: 'DELETE' });
      toast.success('Blacklist rule removed');
      setDeleteBlTarget(null);
      void loadBlacklists();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setSavingBl(false);
    }
  };

  const auditColumns = useMemo<ColumnDef<AuditLogRecord, unknown>[]>(
    () => [
      {
        id: 'sequence',
        header: t('security.col.seq'),
        meta: { sortKey: 'sequence', align: 'right' },
        cell: ({ row }) => `#${row.original.sequence}`,
      },
      {
        id: 'action',
        header: t('security.col.actionResource'),
        meta: { sortKey: 'action' },
        cell: ({ row }) => (
          <div>
            <div className="font-mono text-xs font-medium text-foreground">
              {row.original.action}
            </div>
            <div className="font-mono text-[11px] text-muted-foreground">
              {row.original.resourceType}:{truncateMiddle(row.original.resourceId, 8, 6)}
            </div>
          </div>
        ),
      },
      {
        id: 'severity',
        header: t('security.col.severity'),
        meta: { sortKey: 'severity' },
        cell: ({ row }) => (
          <StatusBadge
            variant={mapDomainStatusToVariant(row.original.severity)}
            label={translateDomainStatus(row.original.severity, t)}
          />
        ),
      },
      {
        id: 'actorType',
        header: t('security.col.actor'),
        meta: { sortKey: 'actorType' },
        cell: ({ row }) => (
          <span className="font-mono text-xs text-muted-foreground">
            {row.original.actorType} ({truncateMiddle(row.original.actorId, 8, 4)})
          </span>
        ),
      },
      {
        id: 'chain',
        header: t('security.col.chain'),
        cell: ({ row }) => (
          <div
            onClick={(e) => e.stopPropagation()}
            className="flex items-center gap-1.5 font-mono text-[11px] text-muted-foreground"
          >
            <span>
              {row.original.prevHash.slice(0, 8)} → {row.original.entryHash.slice(0, 10)}
            </span>
            <CopyButton value={row.original.entryHash} />
          </div>
        ),
      },
      {
        id: 'timestamp',
        header: t('security.col.timestamp'),
        meta: { sortKey: 'timestamp', align: 'right' },
        cell: ({ row }) => formatDateTime(row.original.timestamp, locale),
      },
    ],
    [t, locale],
  );

  const anomalyColumns = useMemo<ColumnDef<AnomalyAlertRecord, unknown>[]>(
    () => [
      {
        id: 'rule',
        header: t('security.col.rule'),
        meta: { sortKey: 'rule' },
        cell: ({ row }) => (
          <span className="font-mono text-xs font-semibold text-foreground">
            {row.original.rule}
          </span>
        ),
      },
      {
        id: 'severity',
        header: t('security.col.severity'),
        meta: { sortKey: 'severity' },
        cell: ({ row }) => (
          <StatusBadge
            variant={mapDomainStatusToVariant(row.original.severity)}
            label={translateDomainStatus(row.original.severity, t)}
          />
        ),
      },
      {
        id: 'actionTaken',
        header: t('security.col.actionTaken'),
        meta: { sortKey: 'actionTaken' },
        cell: ({ row }) => (
          <span className="font-mono text-xs text-muted-foreground">
            {row.original.actionTaken}
          </span>
        ),
      },
      {
        id: 'ip',
        header: t('security.col.clientIp'),
        cell: ({ row }) => (
          <span className="font-mono text-xs text-muted-foreground">
            {row.original.clientIp ?? '—'}
          </span>
        ),
      },
      {
        id: 'status',
        header: t('common.status'),
        cell: ({ row }) => (
          <StatusBadge
            variant={row.original.resolvedAt ? 'success' : 'danger'}
            label={row.original.resolvedAt ? t('status.resolved') : t('status.unresolved')}
          />
        ),
      },
      {
        id: 'createdAt',
        header: t('common.createdAt'),
        meta: { sortKey: 'createdAt', align: 'right' },
        cell: ({ row }) => formatDateTime(row.original.createdAt, locale),
      },
      {
        id: 'actions',
        header: t('common.actions'),
        enableHiding: false,
        cell: ({ row }) =>
          canResolveAnomaly && !row.original.resolvedAt ? (
            <Button
              size="sm"
              variant="outline"
              onClick={() => void handleResolveAnomaly(row.original.id)}
            >
              <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t('security.anomalies.resolve')}</span>
            </Button>
          ) : (
            <span className="text-xs text-subtle-foreground">—</span>
          ),
      },
    ],
    [t, locale, canResolveAnomaly, handleResolveAnomaly],
  );

  const blacklistColumns = useMemo<ColumnDef<BlacklistRecord, unknown>[]>(
    () => [
      {
        id: 'type',
        header: t('security.col.type'),
        meta: { sortKey: 'type' },
        cell: ({ row }) => <StatusBadge variant="danger" label={row.original.type} />,
      },
      {
        id: 'value',
        header: t('security.col.value'),
        meta: { sortKey: 'value' },
        cell: ({ row }) => (
          <div className="flex items-center gap-1.5 font-mono text-xs text-foreground">
            <span>{row.original.value}</span>
            <CopyButton value={row.original.value} />
          </div>
        ),
      },
      {
        id: 'scope',
        header: t('security.col.scope'),
        cell: ({ row }) => (
          <span className="text-xs text-muted-foreground">
            {row.original.productId
              ? products.find((p) => p.id === row.original.productId)?.name ??
                row.original.productId.slice(0, 8)
              : t('common.global')}
          </span>
        ),
      },
      {
        id: 'reason',
        header: t('common.reason'),
        cell: ({ row }) => (
          <span className="text-xs text-muted-foreground">{row.original.reason ?? '—'}</span>
        ),
      },
      {
        id: 'expiresAt',
        header: t('common.expiresAt'),
        meta: { sortKey: 'expiresAt', align: 'right' },
        cell: ({ row }) =>
          row.original.expiresAt
            ? formatDateTime(row.original.expiresAt, locale)
            : t('common.permanent'),
      },
      {
        id: 'actions',
        header: t('common.actions'),
        enableHiding: false,
        cell: ({ row }) =>
          canManageBlacklist ? (
            <Button
              size="sm"
              variant="ghost"
              aria-label={`${t('common.delete')} ${row.original.value}`}
              title={t('common.delete')}
              onClick={() => setDeleteBlTarget(row.original)}
            >
              <Trash2 className="h-3.5 w-3.5 text-status-danger-fg" aria-hidden="true" />
            </Button>
          ) : (
            <span className="text-xs text-subtle-foreground">—</span>
          ),
      },
    ],
    [products, t, locale, canManageBlacklist],
  );

  const auditChips: ActiveFilterChip[] = [];
  if (auditSeverity) {
    auditChips.push({
      key: 'sev',
      label: `${t('security.col.severity')}: ${translateDomainStatus(auditSeverity, t)}`,
      onRemove: () => {
        setAuditSeverity('');
        setAuditPage(1);
      },
    });
  }
  if (auditActionFilter.trim()) {
    auditChips.push({
      key: 'act',
      label: `${t('security.chip.action')}: ${auditActionFilter.trim()}`,
      onRemove: () => {
        setAuditActionFilter('');
        setAuditPage(1);
      },
    });
  }

  return (
    <div className="min-w-0 space-y-5">
      <PageHeader
        title={t('security.title')}
        subtitle={t('security.subtitle')}
        actions={
          canManageBlacklist ? (
            <ShimmerButton size="sm" onClick={() => setBlModalOpen(true)}>
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t('security.blacklist.add')}</span>
            </ShimmerButton>
          ) : null
        }
      />

      <Tabs
        value={effectiveTab}
        onValueChange={(next) => setActiveTab(resolveSecurityTab(next, canViewAudit))}
      >
        <TabsList>
          {canViewAudit ? (
            <TabsTrigger value="audit">
              <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t('security.tab.audit')}</span>
            </TabsTrigger>
          ) : null}
          <TabsTrigger value="anomalies">
            <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t('security.tab.anomalies')}</span>
          </TabsTrigger>
          <TabsTrigger value="blacklists">
            <Ban className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t('security.tab.blacklists')}</span>
          </TabsTrigger>
        </TabsList>

        {/* Audit Chain & Verifier */}
        {canViewAudit ? (
          <TabsContent value="audit" className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-card p-3.5">
              <div className="flex flex-wrap items-center gap-2">
                <Button size="sm" loading={verifying} onClick={() => void handleVerifyChain()}>
                  <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>
                    {verifying ? t('security.audit.verifying') : t('security.audit.verify')}
                  </span>
                </Button>
                {canCheckpoint ? (
                  <Button
                    size="sm"
                    variant="outline"
                    loading={checkpointing}
                    onClick={() => void handleCreateCheckpoint()}
                  >
                    <Stamp className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t('security.audit.checkpoint')}</span>
                  </Button>
                ) : null}
                <Button size="sm" variant="outline" onClick={() => void handleExportAudit()}>
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{t('security.audit.export')}</span>
                </Button>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  aria-label={t('security.filter.actionPlaceholder')}
                  value={auditActionFilter}
                  onChange={(e) => {
                    setAuditActionFilter(e.target.value);
                    setAuditPage(1);
                  }}
                  placeholder={t('security.filter.actionPlaceholder')}
                  className="h-8 w-44 text-xs"
                />
                <SelectNative
                  aria-label={t('security.col.severity')}
                  value={auditSeverity}
                  onChange={(e) => {
                    setAuditSeverity(e.target.value);
                    setAuditPage(1);
                  }}
                  className="h-8 w-40 text-xs"
                >
                  <option value="">{t('security.filter.allSeverities')}</option>
                  {SEVERITIES.map((s) => (
                    <option key={s} value={s}>
                      {translateDomainStatus(s, t)}
                    </option>
                  ))}
                </SelectNative>
              </div>
            </div>

            {verifyResult ? (
              <div
                role="status"
                aria-live="polite"
                data-testid="audit-verify-result"
                className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3 text-xs ${
                  verifyResult.valid
                    ? 'border-status-success-border bg-status-success-bg text-status-success-fg'
                    : 'border-status-danger-border bg-status-danger-bg text-status-danger-fg'
                }`}
              >
                <div className="flex items-center gap-2">
                  <StatusBadge
                    variant={verifyResult.valid ? 'success' : 'danger'}
                    label={verifyResult.valid ? t('status.valid') : t('status.tampered')}
                  />
                  <span>
                    {verifyResult.valid
                      ? t('security.audit.validBanner', {
                          checked: verifyResult.checkedCount,
                          head: verifyResult.headSequence,
                          checkpoints: verifyResult.checkpointsVerified,
                        })
                      : t('security.audit.brokenBanner', {
                          seq: verifyResult.firstBrokenSequence ?? '?',
                          reason: verifyResult.reason ?? 'Hash mismatch',
                        })}
                  </span>
                </div>
                {verifyResult.headHash ? (
                  <code className="font-mono text-[11px]">
                    head: {truncateMiddle(verifyResult.headHash, 10, 8)}
                  </code>
                ) : null}
              </div>
            ) : null}

            <DataTable
              data={auditLogs}
              columns={auditColumns}
              meta={auditMeta}
              loading={loadingAudit}
              error={auditError}
              onRetry={() => void loadAudit()}
              sortBy={auditSort}
              sortOrder={auditOrder}
              onSortChange={(col, ord) => {
                setAuditSort(col);
                setAuditOrder(ord);
                setAuditPage(1);
              }}
              onPageChange={setAuditPage}
              onRowClick={(row) => setSelectedAudit(row)}
              filterChips={auditChips}
              onClearFilters={() => {
                setAuditSeverity('');
                setAuditActionFilter('');
                setAuditPage(1);
              }}
            />
          </TabsContent>
        ) : null}

        {/* Anomalies */}
        <TabsContent value="anomalies" className="space-y-4">
          <div className="flex flex-wrap items-center gap-3">
            <SelectNative
              aria-label={t('security.col.rule')}
              value={anomRule}
              onChange={(e) => {
                setAnomRule(e.target.value);
                setAnomPage(1);
              }}
              className="w-52"
            >
              <option value="">{t('security.filter.allRules')}</option>
              {ANOMALY_RULES.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </SelectNative>
            <SelectNative
              aria-label={t('security.col.severity')}
              value={anomSeverity}
              onChange={(e) => {
                setAnomSeverity(e.target.value);
                setAnomPage(1);
              }}
              className="w-44"
            >
              <option value="">{t('security.filter.allSeverities')}</option>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {translateDomainStatus(s, t)}
                </option>
              ))}
            </SelectNative>
            <div className="flex items-center gap-2">
              <Switch
                id="anom-unresolved"
                aria-label={t('security.anomalies.unresolvedOnly')}
                checked={anomUnresolvedOnly}
                onCheckedChange={(v) => {
                  setAnomUnresolvedOnly(v);
                  setAnomPage(1);
                }}
              />
              <Label htmlFor="anom-unresolved">{t('security.anomalies.unresolvedOnly')}</Label>
            </div>
          </div>

          <DataTable
            data={anomalies}
            columns={anomalyColumns}
            meta={anomMeta}
            loading={loadingAnom}
            error={anomError}
            onRetry={() => void loadAnomalies()}
            sortBy={anomSort}
            sortOrder={anomOrder}
            onSortChange={(col, ord) => {
              setAnomSort(col);
              setAnomOrder(ord);
              setAnomPage(1);
            }}
            onPageChange={setAnomPage}
          />
        </TabsContent>

        {/* Blacklists */}
        <TabsContent value="blacklists" className="space-y-4">
          <div className="flex flex-wrap items-center gap-3">
            <SelectNative
              aria-label={t('security.col.type')}
              value={blTypeFilter}
              onChange={(e) => {
                setBlTypeFilter(e.target.value);
                setBlPage(1);
              }}
              className="w-52"
            >
              <option value="">{t('security.filter.allBlacklistTypes')}</option>
              {BLACKLIST_TYPES.map((bt) => (
                <option key={bt} value={bt}>
                  {bt}
                </option>
              ))}
            </SelectNative>
          </div>

          <DataTable
            data={blacklists}
            columns={blacklistColumns}
            meta={blMeta}
            loading={loadingBl}
            error={blError}
            onRetry={() => void loadBlacklists()}
            sortBy={blSort}
            sortOrder={blOrder}
            onSortChange={(col, ord) => {
              setBlSort(col);
              setBlOrder(ord);
              setBlPage(1);
            }}
            onPageChange={setBlPage}
          />
        </TabsContent>
      </Tabs>

      {/* Audit Log Detail SlideOverDrawer (M4-P02) */}
      <SlideOverDrawer
        open={Boolean(selectedAudit)}
        onOpenChange={(open) => {
          if (!open) setSelectedAudit(null);
        }}
        title={t('security.audit.detailTitle', { seq: selectedAudit?.sequence ?? '' })}
        subtitle={selectedAudit?.action}
        copyId={selectedAudit?.id}
      >
        {selectedAudit ? (
          <div className="space-y-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-card p-3">
              <StatusBadge
                variant={mapDomainStatusToVariant(selectedAudit.severity)}
                label={translateDomainStatus(selectedAudit.severity, t)}
              />
              <span className="font-mono tabular-nums text-muted-foreground">
                {formatDateTime(selectedAudit.timestamp, locale)}
              </span>
            </div>

            <dl className="grid grid-cols-1 gap-3 rounded-lg border border-border bg-card p-3.5 sm:grid-cols-2">
              <div>
                <dt className="text-muted-foreground">{t('security.col.actor')}</dt>
                <dd className="mt-0.5 break-all font-mono text-foreground">
                  {selectedAudit.actorType}: {selectedAudit.actorId}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">{t('security.audit.resource')}</dt>
                <dd className="mt-0.5 break-all font-mono text-foreground">
                  {selectedAudit.resourceType}: {selectedAudit.resourceId}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">{t('security.col.clientIp')}</dt>
                <dd className="mt-0.5 font-mono text-foreground">
                  {selectedAudit.clientIp ?? '—'}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">{t('security.audit.userAgent')}</dt>
                <dd className="mt-0.5 break-all font-mono text-foreground">
                  {selectedAudit.userAgent ?? '—'}
                </dd>
              </div>
            </dl>

            <div className="space-y-2 rounded-lg border border-border bg-card p-3.5">
              <div className="space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">{t('security.audit.prevHash')}</span>
                  <CopyButton value={selectedAudit.prevHash} />
                </div>
                <code className="block break-all rounded border border-border bg-background p-2 font-mono text-[11px] text-foreground">
                  {selectedAudit.prevHash}
                </code>
              </div>
              <div className="space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-muted-foreground">{t('security.audit.entryHash')}</span>
                  <CopyButton value={selectedAudit.entryHash} />
                </div>
                <code className="block break-all rounded border border-border bg-background p-2 font-mono text-[11px] text-foreground">
                  {selectedAudit.entryHash}
                </code>
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-muted-foreground">
                  {t('security.audit.metadata')}
                </span>
                {selectedAudit.metadata ? (
                  <CopyButton value={JSON.stringify(selectedAudit.metadata, null, 2)} label="JSON" />
                ) : null}
              </div>
              <pre className="max-h-72 overflow-auto rounded-lg border border-border bg-background p-3 font-mono text-[11px] text-foreground">
                {selectedAudit.metadata
                  ? JSON.stringify(selectedAudit.metadata, null, 2)
                  : '{}'}
              </pre>
            </div>
          </div>
        ) : null}
      </SlideOverDrawer>

      {/* Add Blacklist Modal */}
      <Modal
        open={blModalOpen}
        onOpenChange={setBlModalOpen}
        title={t('security.blacklist.add')}
        footer={
          <>
            <Button variant="outline" onClick={() => setBlModalOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" form="add-blacklist-form" loading={savingBl}>
              {t('common.save')}
            </Button>
          </>
        }
      >
        <form
          id="add-blacklist-form"
          onSubmit={(e) => void handleAddBlacklist(e)}
          className="space-y-3"
        >
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="bl-type">{t('security.blacklist.dimensionType')}</Label>
              <SelectNative
                id="bl-type"
                value={blType}
                onChange={(e) => setBlType(e.target.value as BlacklistType)}
              >
                {BLACKLIST_TYPES.map((bt) => (
                  <option key={bt} value={bt}>
                    {bt}
                  </option>
                ))}
              </SelectNative>
            </div>
            <div className="space-y-1">
              <Label htmlFor="bl-scope">{t('security.col.scope')}</Label>
              <SelectNative
                id="bl-scope"
                value={blProductId}
                onChange={(e) => setBlProductId(e.target.value)}
              >
                <option value="">{t('common.global')}</option>
                {products.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </SelectNative>
            </div>
          </div>

          <div className="space-y-1">
            <Label htmlFor="bl-val">{t('security.blacklist.targetValue')}</Label>
            <Input
              id="bl-val"
              required
              value={blValue}
              onChange={(e) => setBlValue(e.target.value)}
              placeholder={t('security.blacklist.targetPlaceholder')}
              className="font-mono"
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="bl-reason">{t('common.reason')}</Label>
              <Input
                id="bl-reason"
                value={blReason}
                onChange={(e) => setBlReason(e.target.value)}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="bl-ttl">
                {t('security.blacklist.ttlHours')} ({t('common.optional')})
              </Label>
              <Input
                id="bl-ttl"
                type="number"
                min={1}
                value={blExpiresHours}
                onChange={(e) => setBlExpiresHours(e.target.value)}
                placeholder={t('common.permanent')}
              />
            </div>
          </div>
        </form>
      </Modal>

      {/* Delete Blacklist ConfirmDialog */}
      <ConfirmDialog
        open={Boolean(deleteBlTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteBlTarget(null);
        }}
        title={`${t('common.delete')} — ${deleteBlTarget?.value ?? ''}`}
        description={t('security.blacklist.deleteDesc')}
        confirmLabel={t('common.delete')}
        cancelLabel={t('common.cancel')}
        loading={savingBl}
        onConfirm={() => void handleDeleteBlacklist()}
      />
    </div>
  );
}
