import { useCallback, useEffect, useMemo, useState } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import { toast } from 'sonner';
import {
  Cpu,
  MonitorSmartphone,
  PowerOff,
  Radio,
  RefreshCw,
  ShieldOff,
} from 'lucide-react';
import { apiRequest, ApiError } from '@/lib/api';
import { useAuth } from '@/contexts/auth-context';
import { useI18n } from '@/i18n';
import { rbac } from '@/lib/rbac';
import { formatBytes, formatDateTime, truncateMiddle } from '@/lib/format';
import { PageHeader } from '@/components/layout/page-header';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { DataTable, type ActiveFilterChip } from '@/components/ui/data-table';
import { SpotlightCard } from '@/components/21st/spotlight-card';
import { StatusBadge } from '@/components/ui/status-badge';
import { mapDomainStatusToVariant, translateDomainStatus } from '@/components/ui/status-helpers';
import { Button } from '@/components/ui/button';
import { SelectNative } from '@/components/ui/input';
import { CopyButton } from '@/components/ui/copy-button';
import type {
  MachineRecord,
  PaginationMeta,
  ProductRecord,
  SanitizedLease,
  SessionsOverviewData,
} from '@/types/api';

export function MachinesPage() {
  const { user } = useAuth();
  const { t, locale } = useI18n();

  const [products, setProducts] = useState<ProductRecord[]>([]);
  const [machines, setMachines] = useState<MachineRecord[]>([]);
  const [machinesMeta, setMachinesMeta] = useState<PaginationMeta | undefined>();
  const [machinesPage, setMachinesPage] = useState(1);
  const [machinesSort, setMachinesSort] = useState('activatedAt');
  const [machinesOrder, setMachinesOrder] = useState<'asc' | 'desc'>('desc');
  const [statusFilter, setStatusFilter] = useState('');
  const [productFilter, setProductFilter] = useState('');
  const [loadingMachines, setLoadingMachines] = useState(true);
  const [machinesError, setMachinesError] = useState<string | null>(null);

  const [sessions, setSessions] = useState<SessionsOverviewData | null>(null);
  const [leasesPage, setLeasesPage] = useState(1);
  const [leasesSort, setLeasesSort] = useState('issuedAt');
  const [leasesOrder, setLeasesOrder] = useState<'asc' | 'desc'>('desc');
  const [loadingSessions, setLoadingSessions] = useState(true);
  const [sessionsError, setSessionsError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const canDeactivate = rbac.canDeactivateMachines(user?.role);
  const canKickClient = rbac.canKickClientSession(user?.role);
  const canViewAdminSessions = rbac.canViewAdminSessions(user?.role);
  const canKickAdmin = rbac.canKickAdminSession(user?.role);

  useEffect(() => {
    void apiRequest<ProductRecord[]>('/api/v1/admin/products', { query: { page: 1, limit: 200 } })
      .then((res) => setProducts(res.data))
      .catch(() => undefined);
  }, []);

  const loadMachines = useCallback(async () => {
    setLoadingMachines(true);
    setMachinesError(null);
    try {
      const res = await apiRequest<MachineRecord[]>('/api/v1/admin/machines', {
        query: {
          page: machinesPage,
          limit: 25,
          sort: machinesSort,
          order: machinesOrder,
          status: statusFilter || undefined,
          productId: productFilter || undefined,
        },
      });
      setMachines(res.data);
      setMachinesMeta(res.meta);
    } catch (err) {
      setMachinesError(err instanceof ApiError ? err.message : t('errors.network'));
    } finally {
      setLoadingMachines(false);
    }
  }, [machinesPage, machinesSort, machinesOrder, statusFilter, productFilter, t]);

  const loadSessions = useCallback(async () => {
    setLoadingSessions(true);
    setSessionsError(null);
    try {
      const res = await apiRequest<SessionsOverviewData>('/api/v1/admin/sessions', {
        query: {
          page: leasesPage,
          limit: 25,
          sort: leasesSort,
          order: leasesOrder,
          productId: productFilter || undefined,
        },
      });
      setSessions(res.data);
    } catch (err) {
      setSessionsError(err instanceof ApiError ? err.message : t('errors.network'));
    } finally {
      setLoadingSessions(false);
    }
  }, [leasesPage, leasesSort, leasesOrder, productFilter, t]);

  useEffect(() => {
    void loadMachines();
  }, [loadMachines]);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  const handleDeactivateMachine = useCallback(async (id: string) => {
    setBusyId(id);
    try {
      const res = await apiRequest<{ revokedLeases: number }>(`/api/v1/admin/machines/${id}`, {
        method: 'DELETE',
        body: { reason: 'Admin deactivated machine from console' },
      });
      toast.success(`Machine deactivated (${res.data.revokedLeases} lease(s) revoked)`);
      void loadMachines();
      void loadSessions();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setBusyId(null);
    }
  }, [loadMachines, loadSessions, t]);

  const handleKickSession = useCallback(async (id: string) => {
    setBusyId(id);
    try {
      await apiRequest(`/api/v1/admin/sessions/${id}`, {
        method: 'DELETE',
        body: { reason: 'Admin force kick from console' },
      });
      toast.success('Session kicked immediately');
      void loadSessions();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setBusyId(null);
    }
  }, [loadSessions, t]);

  const machineColumns = useMemo<ColumnDef<MachineRecord, unknown>[]>(
    () => [
      {
        id: 'name',
        header: t('machines.col.host'),
        meta: { sortKey: 'name' },
        cell: ({ row }) => (
          <div className="min-w-0">
            <div className="flex items-center gap-1.5 font-medium text-foreground">
              <span className="truncate">{row.original.name || t('machines.unnamedHost')}</span>
              {row.original.isVm ? (
                <StatusBadge variant="warning" label={t('machines.vmDetected')} />
              ) : null}
            </div>
            <div className="text-[11px] text-muted-foreground">
              {row.original.platform || '—'} {row.original.osInfo ? `· ${row.original.osInfo}` : ''}
            </div>
          </div>
        ),
      },
      {
        id: 'fingerprint',
        header: t('machines.col.fingerprint'),
        cell: ({ row }) => (
          <div className="flex items-center gap-1.5 font-mono text-xs">
            <span>{truncateMiddle(row.original.fingerprintHash, 10, 6)}</span>
            <CopyButton value={row.original.fingerprintHash} />
          </div>
        ),
      },
      {
        id: 'hardware',
        header: t('machines.col.hardware'),
        cell: ({ row }) => (
          <span className="font-mono text-xs tabular-nums text-muted-foreground">
            {row.original.cores ?? '—'}C / {formatBytes(row.original.memoryBytes)}
          </span>
        ),
      },
      {
        id: 'status',
        header: t('common.status'),
        meta: { sortKey: 'status' },
        cell: ({ row }) => (
          <StatusBadge
            variant={mapDomainStatusToVariant(row.original.status)}
            label={translateDomainStatus(row.original.status, t)}
          />
        ),
      },
      {
        id: 'lastHeartbeatAt',
        header: t('machines.col.lastHeartbeat'),
        meta: { sortKey: 'lastHeartbeatAt', align: 'right' },
        cell: ({ row }) => formatDateTime(row.original.lastHeartbeatAt, locale),
      },
      {
        id: 'activatedAt',
        header: t('machines.col.activated'),
        meta: { sortKey: 'activatedAt', align: 'right' },
        cell: ({ row }) => formatDateTime(row.original.activatedAt, locale),
      },
      {
        id: 'actions',
        header: t('common.actions'),
        enableHiding: false,
        cell: ({ row }) =>
          canDeactivate && row.original.status !== 'deactivated' && row.original.status !== 'revoked' ? (
            <Button
              size="sm"
              variant="destructive"
              loading={busyId === row.original.id}
              onClick={() => void handleDeactivateMachine(row.original.id)}
            >
              <PowerOff className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t('machines.action.deactivate')}</span>
            </Button>
          ) : (
            <span className="text-xs text-subtle-foreground">—</span>
          ),
      },
    ],
    [t, locale, canDeactivate, busyId, handleDeactivateMachine],
  );

  const leaseColumns = useMemo<ColumnDef<SanitizedLease, unknown>[]>(
    () => [
      {
        id: 'sessionType',
        header: t('machines.col.type'),
        meta: { sortKey: 'sessionType' },
        cell: ({ row }) => (
          <StatusBadge variant="info" label={row.original.sessionType} />
        ),
      },
      {
        id: 'clientIp',
        header: t('machines.col.ip'),
        cell: ({ row }) => (
          <span className="font-mono text-xs text-foreground">
            {row.original.clientIp ?? '—'}
          </span>
        ),
      },
      {
        id: 'status',
        header: t('common.status'),
        meta: { sortKey: 'status' },
        cell: ({ row }) => (
          <StatusBadge
            variant={mapDomainStatusToVariant(row.original.status)}
            label={translateDomainStatus(row.original.status, t)}
          />
        ),
      },
      {
        id: 'issuedAt',
        header: t('machines.col.issued'),
        meta: { sortKey: 'issuedAt', align: 'right' },
        cell: ({ row }) => formatDateTime(row.original.issuedAt, locale),
      },
      {
        id: 'expiresAt',
        header: t('common.expiresAt'),
        meta: { sortKey: 'expiresAt', align: 'right' },
        cell: ({ row }) => formatDateTime(row.original.expiresAt, locale),
      },
      {
        id: 'actions',
        header: t('common.actions'),
        enableHiding: false,
        cell: ({ row }) =>
          canKickClient && row.original.status === 'active' ? (
            <Button
              size="sm"
              variant="destructive"
              loading={busyId === row.original.id}
              onClick={() => void handleKickSession(row.original.id)}
            >
              <ShieldOff className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t('machines.action.kick')}</span>
            </Button>
          ) : (
            <span className="text-xs text-subtle-foreground">—</span>
          ),
      },
    ],
    [t, locale, canKickClient, busyId, handleKickSession],
  );

  const chips: ActiveFilterChip[] = [];
  if (productFilter) {
    chips.push({
      key: 'product',
      label: `${t('common.product')}: ${products.find((p) => p.id === productFilter)?.name ?? productFilter}`,
      onRemove: () => {
        setProductFilter('');
        setMachinesPage(1);
      },
    });
  }
  if (statusFilter) {
    chips.push({
      key: 'status',
      label: `${t('common.status')}: ${translateDomainStatus(statusFilter, t)}`,
      onRemove: () => {
        setStatusFilter('');
        setMachinesPage(1);
      },
    });
  }

  return (
    <div className="min-w-0 space-y-5">
      <PageHeader
        title={t('machines.title')}
        subtitle={t('machines.subtitle')}
        actions={
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              void loadMachines();
              void loadSessions();
            }}
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t('common.refresh')}</span>
          </Button>
        }
      />

      <Tabs defaultValue="machines">
        <TabsList>
          <TabsTrigger value="machines">
            <MonitorSmartphone className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t('machines.tab.machines')}</span>
          </TabsTrigger>
          <TabsTrigger value="sessions">
            <Radio className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t('machines.tab.sessions')}</span>
          </TabsTrigger>
        </TabsList>

        <TabsContent value="machines" className="space-y-4">
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
            <SelectNative
              aria-label={t('common.product')}
              value={productFilter}
              onChange={(e) => {
                setProductFilter(e.target.value);
                setMachinesPage(1);
              }}
            >
              <option value="">{t('common.all')} — {t('common.product')}</option>
              {products.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </SelectNative>
            <SelectNative
              aria-label={t('common.status')}
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value);
                setMachinesPage(1);
              }}
            >
              <option value="">{t('common.all')} — {t('common.status')}</option>
              <option value="active">{t('status.active')}</option>
              <option value="dead">{t('status.dead')}</option>
              <option value="deactivated">{t('status.deactivated')}</option>
              <option value="revoked">{t('status.revoked')}</option>
            </SelectNative>
          </div>

          <DataTable
            data={machines}
            columns={machineColumns}
            meta={machinesMeta}
            loading={loadingMachines}
            error={machinesError}
            onRetry={() => void loadMachines()}
            sortBy={machinesSort}
            sortOrder={machinesOrder}
            onSortChange={(col, ord) => {
              setMachinesSort(col);
              setMachinesOrder(ord);
              setMachinesPage(1);
            }}
            onPageChange={setMachinesPage}
            filterChips={chips}
            onClearFilters={() => {
              setProductFilter('');
              setStatusFilter('');
              setMachinesPage(1);
            }}
          />
        </TabsContent>

        <TabsContent value="sessions" className="space-y-5">
          {/* Live TLS 1.3 Socket Connections */}
          <SpotlightCard className="p-4">
            <div className="mb-3 flex items-center justify-between gap-2">
              <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
                <Cpu className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
                <span>{t('machines.sessions.liveTls')}</span>
              </h3>
              <StatusBadge
                variant={(sessions?.liveTls.length ?? 0) > 0 ? 'success' : 'neutral'}
                label={t('machines.sessions.liveCount', { count: sessions?.liveTls.length ?? 0 })}
              />
            </div>

            {(sessions?.liveTls.length ?? 0) === 0 ? (
              <div className="rounded-md border border-dashed border-border py-6 text-center text-xs text-muted-foreground">
                {t('common.noData')}
              </div>
            ) : (
              <div className="w-full overflow-x-auto">
                <table className="w-full min-w-[600px] border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-border text-muted-foreground">
                      <th scope="col" className="px-3 py-2 font-medium">
                        {t('machines.col.connection')}
                      </th>
                      <th scope="col" className="px-3 py-2 font-medium">
                        {t('machines.col.ipTls')}
                      </th>
                      <th scope="col" className="px-3 py-2 font-medium">
                        {t('machines.col.connected')}
                      </th>
                      <th scope="col" className="px-3 py-2 text-right font-medium">
                        {t('common.actions')}
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {sessions?.liveTls.map((conn) => (
                      <tr key={conn.connectionId} className="border-b border-border last:border-b-0">
                        <td className="px-3 py-2 font-mono text-foreground">
                          {truncateMiddle(conn.connectionId, 10, 6)}
                        </td>
                        <td className="px-3 py-2 font-mono text-muted-foreground">
                          {conn.clientIp} · {conn.tlsProtocol ?? 'TLS'}
                        </td>
                        <td className="px-3 py-2 font-mono tabular-nums text-muted-foreground">
                          {formatDateTime(conn.connectedAt, locale)}
                        </td>
                        <td className="px-3 py-2 text-right">
                          {canKickClient ? (
                            <Button
                              size="sm"
                              variant="destructive"
                              loading={busyId === conn.connectionId}
                              onClick={() => void handleKickSession(conn.connectionId)}
                            >
                              {t('machines.action.kick')}
                            </Button>
                          ) : (
                            '—'
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </SpotlightCard>

          {/* Active HTTP / Borrow / Portal Leases */}
          <div className="space-y-2">
            <h3 className="text-sm font-semibold text-foreground">
              {t('machines.sessions.leases')}
            </h3>
            <DataTable
              data={sessions?.leases ?? []}
              columns={leaseColumns}
              meta={sessions?.leasesMeta}
              loading={loadingSessions}
              error={sessionsError}
              onRetry={() => void loadSessions()}
              sortBy={leasesSort}
              sortOrder={leasesOrder}
              onSortChange={(col, ord) => {
                setLeasesSort(col);
                setLeasesOrder(ord);
                setLeasesPage(1);
              }}
              onPageChange={setLeasesPage}
            />
          </div>

          {/* Admin Web Sessions (visible for super_admin / admin / auditor only) */}
          {canViewAdminSessions ? (
            <SpotlightCard className="p-4">
              <div className="mb-3 flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-foreground">
                  {t('machines.sessions.admin')}
                </h3>
                <span className="font-mono text-xs text-muted-foreground">
                  {sessions?.adminSessions.length ?? 0}
                </span>
              </div>
              <div className="w-full overflow-x-auto">
                <table className="w-full min-w-[600px] border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-border text-muted-foreground">
                      <th scope="col" className="px-3 py-2 font-medium">
                        {t('machines.col.sessionId')}
                      </th>
                      <th scope="col" className="px-3 py-2 font-medium">
                        {t('machines.col.clientIp')}
                      </th>
                      <th scope="col" className="px-3 py-2 font-medium">
                        {t('users.col.totp')}
                      </th>
                      <th scope="col" className="px-3 py-2 text-right font-medium">
                        {t('machines.col.lastActivity')}
                      </th>
                      <th scope="col" className="px-3 py-2 text-right font-medium">
                        {t('common.actions')}
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {(sessions?.adminSessions ?? []).map((adm) => (
                      <tr key={adm.id} className="border-b border-border last:border-b-0">
                        <td className="px-3 py-2 font-mono text-foreground">
                          {truncateMiddle(adm.id, 10, 6)}
                        </td>
                        <td className="px-3 py-2 font-mono text-muted-foreground">
                          {adm.clientIp ?? '—'}
                        </td>
                        <td className="px-3 py-2">
                          <StatusBadge
                            variant={adm.totpVerified ? 'success' : 'neutral'}
                            label={
                              adm.totpVerified
                                ? t('machines.sessions.verified')
                                : t('machines.sessions.standard')
                            }
                          />
                        </td>
                        <td className="px-3 py-2 text-right font-mono tabular-nums text-muted-foreground">
                          {formatDateTime(adm.lastActivityAt, locale)}
                        </td>
                        <td className="px-3 py-2 text-right">
                          {canKickAdmin ? (
                            <Button
                              size="sm"
                              variant="destructive"
                              loading={busyId === adm.id}
                              onClick={() => void handleKickSession(adm.id)}
                            >
                              {t('machines.action.kick')}
                            </Button>
                          ) : (
                            '—'
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </SpotlightCard>
          ) : null}
        </TabsContent>
      </Tabs>
    </div>
  );
}
