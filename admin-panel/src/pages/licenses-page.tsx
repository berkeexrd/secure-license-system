import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { useSearchParams } from 'react-router-dom';
import type { ColumnDef } from '@tanstack/react-table';
import { toast } from 'sonner';
import {
  Download,
  KeyRound,
  Layers,
  Plus,
  Search,
} from 'lucide-react';
import { apiRequest, ApiError, triggerBrowserDownload } from '@/lib/api';
import { useAuth } from '@/contexts/auth-context';
import { useI18n } from '@/i18n';
import { rbac } from '@/lib/rbac';
import { copyTextToClipboard, formatDateTime, formatNumber } from '@/lib/format';
import { PageHeader } from '@/components/layout/page-header';
import { ShimmerButton } from '@/components/21st/shimmer-button';
import { Button } from '@/components/ui/button';
import { Input, Label, SelectNative } from '@/components/ui/input';
import { ConfirmDialog, Modal } from '@/components/ui/dialog';
import { CopyButton } from '@/components/ui/copy-button';
import { StatusBadge } from '@/components/ui/status-badge';
import { mapDomainStatusToVariant, translateDomainStatus } from '@/components/ui/status-helpers';
import { DataTable, type ActiveFilterChip } from '@/components/ui/data-table';
import { LicenseDrawer } from '@/pages/licenses-drawer';
import type {
  LicenseStatus,
  PaginationMeta,
  PolicyRecord,
  ProductRecord,
  SanitizedLicense,
} from '@/types/api';

const LICENSE_STATUSES: LicenseStatus[] = [
  'active',
  'inactive',
  'suspended',
  'frozen',
  'expired',
  'revoked',
  'banned',
];

interface BulkIssuedState {
  batchId: string;
  items: Array<{ license: SanitizedLicense; licenseKey: string }>;
}

export function LicensesPage() {
  const { user } = useAuth();
  const { t, locale } = useI18n();
  const [searchParams, setSearchParams] = useSearchParams();

  const [licenses, setLicenses] = useState<SanitizedLicense[]>([]);
  const [meta, setMeta] = useState<PaginationMeta | undefined>();
  const [products, setProducts] = useState<ProductRecord[]>([]);
  const [policies, setPolicies] = useState<PolicyRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Filters & Pagination
  const [page, setPage] = useState(1);
  const [sortBy, setSortBy] = useState('createdAt');
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('desc');
  const [search, setSearch] = useState('');
  const [productId, setProductId] = useState('');
  const [policyId, setPolicyId] = useState('');
  const [statusFilter, setStatusFilter] = useState('');

  // Multi-page ID-keyed selection
  const [selectedIds, setSelectedIds] = useState<Record<string, boolean>>({});
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkRevokeConfirmOpen, setBulkRevokeConfirmOpen] = useState(false);

  // Drawer & Modals
  const [drawerLicenseId, setDrawerLicenseId] = useState<string | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [bulkOpen, setBulkOpen] = useState(false);

  // Create form state
  const [formProductId, setFormProductId] = useState('');
  const [formPolicyId, setFormPolicyId] = useState('');
  const [formNote, setFormNote] = useState('');
  const [formMaxMachines, setFormMaxMachines] = useState('');
  const [formBulkCount, setFormBulkCount] = useState('10');
  const [submitting, setSubmitting] = useState(false);

  // One-time plaintext key reveal modals (strictly React memory, NEVER storage!)
  const [oneTimeKey, setOneTimeKey] = useState<string | null>(null);
  const [bulkIssued, setBulkIssued] = useState<BulkIssuedState | null>(null);
  const fetchedProductsRef = useRef<Set<string>>(new Set());
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const canCreate = rbac.canCreateLicenses(user?.role);
  const canBulkRevoke = rbac.canBulkRevokeLicenses(user?.role);

  useEffect(() => {
    if (searchParams.get('action') === 'create' && canCreate) {
      setCreateOpen(true);
      searchParams.delete('action');
      setSearchParams(searchParams, { replace: true });
    }
  }, [searchParams, setSearchParams, canCreate]);

  const loadReferenceData = useCallback(async () => {
    try {
      const [prodRes, polRes] = await Promise.all([
        apiRequest<ProductRecord[]>('/api/v1/admin/products', {
          query: { page: 1, limit: 200, sort: 'createdAt', order: 'desc' },
        }),
        apiRequest<PolicyRecord[]>('/api/v1/admin/policies', {
          query: { page: 1, limit: 200, sort: 'createdAt', order: 'desc' },
        }),
      ]);
      if (!mountedRef.current) return;
      setProducts(prodRes.data);
      setPolicies(polRes.data);
      fetchedProductsRef.current.clear();
      const defaultProdId = prodRes.data[0]?.id ?? '';
      if (defaultProdId) {
        setFormProductId((prev) => prev || defaultProdId);
      }
    } catch {
      // Handled by main table
    }
  }, []);

  const loadLicenses = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<SanitizedLicense[]>('/api/v1/admin/licenses', {
        query: {
          page,
          limit: 25,
          sort: sortBy,
          order: sortOrder,
          search: search.trim() || undefined,
          productId: productId || undefined,
          policyId: policyId || undefined,
          status: statusFilter || undefined,
        },
      });
      setLicenses(res.data);
      setMeta(res.meta);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('errors.network'));
    } finally {
      setLoading(false);
    }
  }, [page, sortBy, sortOrder, search, productId, policyId, statusFilter, t]);

  useEffect(() => {
    void loadReferenceData();
  }, [loadReferenceData]);

  useEffect(() => {
    void loadLicenses();
  }, [loadLicenses]);

  const productMap = useMemo(() => new Map(products.map((p) => [p.id, p])), [products]);
  const policyMap = useMemo(() => new Map(policies.map((p) => [p.id, p])), [policies]);

  const formPolicies = useMemo(
    () => policies.filter((p) => p.productId === formProductId),
    [policies, formProductId],
  );

  const drawerLicense = useMemo(
    () => (drawerLicenseId ? (licenses.find((l) => l.id === drawerLicenseId) ?? null) : null),
    [drawerLicenseId, licenses],
  );
  const drawerProductName = drawerLicense
    ? (productMap.get(drawerLicense.productId)?.name ?? null)
    : null;

  // Keep formPolicyId strictly valid for the selected product (clears immediately on 0-policy product)
  useEffect(() => {
    if (!formProductId || formPolicies.length === 0) {
      if (formPolicyId !== '') setFormPolicyId('');
      return;
    }
    if (!formPolicies.some((p) => p.id === formPolicyId)) {
      setFormPolicyId(formPolicies[0]?.id ?? '');
    }
  }, [formProductId, formPolicies, formPolicyId]);

  // Lazy-fetch policies once per product when none are cached locally
  useEffect(() => {
    if (!formProductId || formPolicies.length > 0) return;
    if (fetchedProductsRef.current.has(formProductId)) return;
    fetchedProductsRef.current.add(formProductId);

    const targetProductId = formProductId;
    void apiRequest<PolicyRecord[]>('/api/v1/admin/policies', {
      query: {
        productId: targetProductId,
        page: 1,
        limit: 200,
        sort: 'createdAt',
        order: 'desc',
      },
    })
      .then((res) => {
        if (!mountedRef.current || res.data.length === 0) return;
        setPolicies((prev) => {
          const byId = new Map(prev.map((p) => [p.id, p]));
          for (const pol of res.data) byId.set(pol.id, pol);
          return Array.from(byId.values());
        });
      })
      .catch(() => {
        fetchedProductsRef.current.delete(targetProductId);
      });
  }, [formProductId, formPolicies.length]);

  const handleCreateSingle = async (e: FormEvent) => {
    e.preventDefault();
    if (!formProductId || !formPolicyId) return;
    setSubmitting(true);
    try {
      const res = await apiRequest<{ license: SanitizedLicense; licenseKey: string }>(
        '/api/v1/admin/licenses',
        {
          method: 'POST',
          body: {
            productId: formProductId,
            policyId: formPolicyId,
            note: formNote.trim() || undefined,
            maxMachinesOverride: formMaxMachines ? Number(formMaxMachines) : undefined,
          },
        },
      );
      setCreateOpen(false);
      setFormNote('');
      setFormMaxMachines('');
      setOneTimeKey(res.data.licenseKey);
      toast.success('License created');
      void loadLicenses();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleCreateBulk = async (e: FormEvent) => {
    e.preventDefault();
    if (!formProductId || !formPolicyId) return;
    setSubmitting(true);
    try {
      const count = Math.max(1, Math.min(1000, Number(formBulkCount) || 10));
      const res = await apiRequest<{
        batchId: string;
        count: number;
        items: Array<{ license: SanitizedLicense; licenseKey: string }>;
      }>('/api/v1/admin/licenses/bulk', {
        method: 'POST',
        body: {
          productId: formProductId,
          policyId: formPolicyId,
          count,
          note: formNote.trim() || undefined,
          format: 'json',
        },
      });
      setBulkOpen(false);
      setFormNote('');
      setBulkIssued({ batchId: res.data.batchId, items: res.data.items });
      toast.success(`${res.data.count} licenses generated`);
      void loadLicenses();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleBulkAction = async (action: 'suspend' | 'freeze' | 'extend' | 'revoke') => {
    const ids = Object.entries(selectedIds)
      .filter(([, selected]) => selected)
      .map(([id]) => id);
    if (ids.length === 0) return;

    setBulkBusy(true);
    try {
      const res = await apiRequest<{
        action: string;
        total: number;
        succeeded: number;
        failed: number;
      }>('/api/v1/admin/licenses/bulk-action', {
        method: 'POST',
        body: {
          ids,
          action,
          addSeconds: action === 'extend' ? 30 * 86400 : undefined,
        },
      });
      toast.success(
        `Bulk ${action}: ${res.data.succeeded}/${res.data.total} succeeded${
          res.data.failed > 0 ? `, ${res.data.failed} failed` : ''
        }`,
      );
      setSelectedIds({});
      void loadLicenses();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setBulkBusy(false);
    }
  };

  const filterChips = useMemo<ActiveFilterChip[]>(() => {
    const chips: ActiveFilterChip[] = [];
    if (search.trim()) {
      chips.push({
        key: 'search',
        label: `${t('common.search')}: ${search.trim()}`,
        onRemove: () => {
          setSearch('');
          setPage(1);
        },
      });
    }
    if (productId) {
      chips.push({
        key: 'product',
        label: `${t('common.product')}: ${productMap.get(productId)?.name ?? productId}`,
        onRemove: () => {
          setProductId('');
          setPage(1);
        },
      });
    }
    if (policyId) {
      chips.push({
        key: 'policy',
        label: `${t('common.policy')}: ${policyMap.get(policyId)?.name ?? policyId}`,
        onRemove: () => {
          setPolicyId('');
          setPage(1);
        },
      });
    }
    if (statusFilter) {
      chips.push({
        key: 'status',
        label: `${t('common.status')}: ${translateDomainStatus(statusFilter, t)}`,
        onRemove: () => {
          setStatusFilter('');
          setPage(1);
        },
      });
    }
    return chips;
  }, [search, productId, policyId, statusFilter, productMap, policyMap, t]);

  const columns = useMemo<ColumnDef<SanitizedLicense, unknown>[]>(
    () => [
      {
        id: 'keyPrefix',
        header: t('licenses.col.key'),
        meta: { sortKey: 'keyPrefix' },
        cell: ({ row }) => (
          <div className="flex items-center gap-2">
            <KeyRound className="h-3.5 w-3.5 shrink-0 text-subtle-foreground" aria-hidden="true" />
            <span className="font-mono text-xs font-medium text-foreground">
              {row.original.keyMasked}
            </span>
          </div>
        ),
      },
      {
        id: 'product',
        header: t('licenses.col.product'),
        cell: ({ row }) => (
          <span className="text-xs text-foreground">
            {productMap.get(row.original.productId)?.name ?? row.original.productId.slice(0, 8)}
          </span>
        ),
      },
      {
        id: 'policy',
        header: t('licenses.col.policy'),
        cell: ({ row }) => {
          const pol = policyMap.get(row.original.policyId);
          return (
            <span className="text-xs text-muted-foreground">
              {pol ? `${pol.name} (${pol.model})` : row.original.policyId.slice(0, 8)}
            </span>
          );
        },
      },
      {
        id: 'status',
        header: t('licenses.col.status'),
        meta: { sortKey: 'status' },
        cell: ({ row }) => (
          <StatusBadge
            variant={mapDomainStatusToVariant(row.original.status)}
            label={translateDomainStatus(row.original.status, t)}
          />
        ),
      },
      {
        id: 'uses',
        header: t('licenses.col.uses'),
        meta: { sortKey: 'uses', align: 'right' },
        cell: ({ row }) => formatNumber(row.original.uses, locale),
      },
      {
        id: 'expiresAt',
        header: t('licenses.col.expires'),
        meta: { sortKey: 'expiresAt', align: 'right' },
        cell: ({ row }) =>
          row.original.expiresAt
            ? formatDateTime(row.original.expiresAt, locale)
            : t('common.perpetual'),
      },
      {
        id: 'createdAt',
        header: t('licenses.col.created'),
        meta: { sortKey: 'createdAt', align: 'right' },
        cell: ({ row }) => formatDateTime(row.original.createdAt, locale),
      },
    ],
    [t, productMap, policyMap, locale],
  );

  const exportBulkCsv = () => {
    if (!bulkIssued) return;
    const header = 'id,product_id,policy_id,batch_id,license_key,key_prefix,status,expires_at,created_at';
    const lines = bulkIssued.items.map(({ license, licenseKey }) =>
      [
        license.id,
        license.productId,
        license.policyId,
        license.batchId ?? bulkIssued.batchId,
        licenseKey,
        license.keyPrefix,
        license.status,
        license.expiresAt ?? '',
        license.createdAt,
      ].join(','),
    );
    const blob = new Blob([[header, ...lines].join('\n')], { type: 'text/csv;charset=utf-8' });
    triggerBrowserDownload(blob, `licenses-${bulkIssued.batchId}.csv`);
  };

  const exportBulkJson = () => {
    if (!bulkIssued) return;
    const blob = new Blob([JSON.stringify(bulkIssued, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    triggerBrowserDownload(blob, `licenses-${bulkIssued.batchId}.json`);
  };

  return (
    <div className="min-w-0 space-y-5">
      <PageHeader
        title={t('licenses.title')}
        subtitle={t('licenses.subtitle')}
        actions={
          canCreate ? (
            <>
              <ShimmerButton type="button" size="sm" onClick={() => setCreateOpen(true)}>
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t('licenses.generate')}</span>
              </ShimmerButton>
              <Button type="button" variant="outline" size="sm" onClick={() => setBulkOpen(true)}>
                <Layers className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t('licenses.bulkGenerate')}</span>
              </Button>
            </>
          ) : null
        }
      />

      {/* Filter Bar */}
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
        <div className="relative">
          <Search
            className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-subtle-foreground"
            aria-hidden="true"
          />
          <Input
            aria-label={t('common.search')}
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder={t('licenses.searchPlaceholder')}
            className="pl-8"
          />
        </div>

        <SelectNative
          aria-label={t('common.product')}
          value={productId}
          onChange={(e) => {
            setProductId(e.target.value);
            setPage(1);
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
          aria-label={t('common.policy')}
          value={policyId}
          onChange={(e) => {
            setPolicyId(e.target.value);
            setPage(1);
          }}
        >
          <option value="">{t('common.all')} — {t('common.policy')}</option>
          {policies
            .filter((p) => !productId || p.productId === productId)
            .map((p) => (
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
            setPage(1);
          }}
        >
          <option value="">{t('common.all')} — {t('common.status')}</option>
          {LICENSE_STATUSES.map((s) => (
            <option key={s} value={s}>
              {translateDomainStatus(s, t)}
            </option>
          ))}
        </SelectNative>
      </div>

      {/* Licenses TanStack Table */}
      <DataTable
        data={licenses}
        columns={columns}
        meta={meta}
        loading={loading}
        error={error}
        onRetry={() => void loadLicenses()}
        sortBy={sortBy}
        sortOrder={sortOrder}
        onSortChange={(col, ord) => {
          setSortBy(col);
          setSortOrder(ord);
          setPage(1);
        }}
        onPageChange={setPage}
        filterChips={filterChips}
        onClearFilters={() => {
          setSearch('');
          setProductId('');
          setPolicyId('');
          setStatusFilter('');
          setPage(1);
        }}
        selectable={canCreate}
        selectedIds={selectedIds}
        onSelectedIdsChange={setSelectedIds}
        onRowClick={(lic) => setDrawerLicenseId(lic.id)}
        getRowDataAttributes={(lic) => ({ 'data-license-id': lic.id })}
        bulkActions={
          <>
            <Button
              size="sm"
              variant="outline"
              loading={bulkBusy}
              onClick={() => void handleBulkAction('suspend')}
            >
              {t('licenses.bulk.suspend')}
            </Button>
            <Button
              size="sm"
              variant="outline"
              loading={bulkBusy}
              onClick={() => void handleBulkAction('freeze')}
            >
              {t('licenses.bulk.freeze')}
            </Button>
            <Button
              size="sm"
              variant="outline"
              loading={bulkBusy}
              onClick={() => void handleBulkAction('extend')}
            >
              {t('licenses.bulk.extend')}
            </Button>
            {canBulkRevoke ? (
              <Button
                size="sm"
                variant="destructive"
                loading={bulkBusy}
                onClick={() => setBulkRevokeConfirmOpen(true)}
              >
                {t('licenses.bulk.revoke')}
              </Button>
            ) : null}
          </>
        }
        emptyNoData={
          <div className="space-y-2.5">
            <p className="text-sm font-medium text-foreground">{t('licenses.emptyTitle')}</p>
            {canCreate ? (
              <Button size="sm" onClick={() => setCreateOpen(true)}>
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t('licenses.generate')}</span>
              </Button>
            ) : null}
          </div>
        }
      />

      {/* Detail Slide-Over Drawer */}
      <LicenseDrawer
        licenseId={drawerLicenseId}
        initialLicense={drawerLicense}
        productName={drawerProductName}
        policies={policies}
        onClose={() => setDrawerLicenseId(null)}
        onChanged={() => void loadLicenses()}
        onRotatedKey={(newKey) => {
          setOneTimeKey(newKey);
        }}
      />

      {/* Create Single License Modal */}
      <Modal
        open={createOpen}
        onOpenChange={setCreateOpen}
        title={t('licenses.modal.createTitle')}
        footer={
          <>
            <Button variant="outline" onClick={() => setCreateOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              type="submit"
              form="create-single-license-form"
              loading={submitting}
              disabled={!formProductId || !formPolicyId}
            >
              {t('licenses.generate')}
            </Button>
          </>
        }
      >
        <form
          id="create-single-license-form"
          onSubmit={(e) => void handleCreateSingle(e)}
          className="space-y-3.5"
        >
          <div className="space-y-1">
            <Label htmlFor="lic-create-prod">{t('common.product')}</Label>
            <SelectNative
              id="lic-create-prod"
              value={formProductId}
              onChange={(e) => setFormProductId(e.target.value)}
              required
            >
              {products.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.keyPrefix})
                </option>
              ))}
            </SelectNative>
          </div>

          <div className="space-y-1">
            <Label htmlFor="lic-create-pol">{t('common.policy')}</Label>
            <SelectNative
              id="lic-create-pol"
              value={formPolicyId}
              onChange={(e) => setFormPolicyId(e.target.value)}
              required
            >
              {formPolicies.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.model})
                </option>
              ))}
            </SelectNative>
          </div>

          <div className="space-y-1">
            <Label htmlFor="lic-create-maxm">
              {t('licenses.form.maxMachinesOverride')} ({t('common.optional')})
            </Label>
            <Input
              id="lic-create-maxm"
              type="number"
              min={1}
              max={100000}
              value={formMaxMachines}
              onChange={(e) => setFormMaxMachines(e.target.value)}
              placeholder={t('licenses.form.inheritDefault')}
            />
          </div>

          <div className="space-y-1">
            <Label htmlFor="lic-create-note">
              {t('licenses.form.note')} ({t('common.optional')})
            </Label>
            <Input
              id="lic-create-note"
              value={formNote}
              onChange={(e) => setFormNote(e.target.value)}
              placeholder={t('licenses.form.notePlaceholder')}
            />
          </div>
        </form>
      </Modal>

      {/* Bulk Generate Modal */}
      <Modal
        open={bulkOpen}
        onOpenChange={setBulkOpen}
        title={t('licenses.modal.bulkTitle')}
        footer={
          <>
            <Button variant="outline" onClick={() => setBulkOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              type="submit"
              form="create-bulk-license-form"
              loading={submitting}
              disabled={!formProductId || !formPolicyId}
            >
              {t('licenses.bulkGenerate')}
            </Button>
          </>
        }
      >
        <form
          id="create-bulk-license-form"
          onSubmit={(e) => void handleCreateBulk(e)}
          className="space-y-3.5"
        >
          <div className="space-y-1">
            <Label htmlFor="lic-bulk-prod">{t('common.product')}</Label>
            <SelectNative
              id="lic-bulk-prod"
              value={formProductId}
              onChange={(e) => setFormProductId(e.target.value)}
              required
            >
              {products.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.keyPrefix})
                </option>
              ))}
            </SelectNative>
          </div>

          <div className="space-y-1">
            <Label htmlFor="lic-bulk-pol">{t('common.policy')}</Label>
            <SelectNative
              id="lic-bulk-pol"
              value={formPolicyId}
              onChange={(e) => setFormPolicyId(e.target.value)}
              required
            >
              {formPolicies.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.model})
                </option>
              ))}
            </SelectNative>
          </div>

          <div className="space-y-1">
            <Label htmlFor="lic-bulk-count">{t('licenses.bulk.count')}</Label>
            <Input
              id="lic-bulk-count"
              type="number"
              min={1}
              max={1000}
              required
              value={formBulkCount}
              onChange={(e) => setFormBulkCount(e.target.value)}
            />
          </div>

          <div className="space-y-1">
            <Label htmlFor="lic-bulk-note">
              {t('licenses.form.note')} ({t('common.optional')})
            </Label>
            <Input
              id="lic-bulk-note"
              value={formNote}
              onChange={(e) => setFormNote(e.target.value)}
              placeholder={t('licenses.form.notePlaceholder')}
            />
          </div>
        </form>
      </Modal>

      {/* Bulk Revoke ConfirmDialog */}
      <ConfirmDialog
        open={bulkRevokeConfirmOpen}
        onOpenChange={setBulkRevokeConfirmOpen}
        title={t('licenses.bulk.revokeConfirmTitle')}
        description={t('licenses.bulk.revokeConfirmDesc', {
          count: Object.values(selectedIds).filter(Boolean).length,
        })}
        confirmLabel={t('licenses.bulk.revoke')}
        cancelLabel={t('common.cancel')}
        destructive
        loading={bulkBusy}
        onConfirm={() => {
          setBulkRevokeConfirmOpen(false);
          void handleBulkAction('revoke');
        }}
      />

      {/* One-Time Plaintext Single Key Reveal Modal */}
      <Modal
        open={Boolean(oneTimeKey)}
        onOpenChange={(open) => {
          if (!open) {
            setOneTimeKey(null);
          }
        }}
        title={t('licenses.modal.issuedTitle')}
        description={t('common.oneTimeWarning')}
        footer={
          <Button
            onClick={() => {
              setOneTimeKey(null);
            }}
          >
            {t('common.close')}
          </Button>
        }
      >
        {oneTimeKey ? (
          <div className="space-y-4">
            <div className="flex items-center justify-between gap-2 rounded-lg border border-status-success-border bg-status-success-bg p-3">
              <code
                data-testid="issued-license-key"
                className="break-all font-mono text-sm font-semibold text-status-success-fg"
              >
                {oneTimeKey}
              </code>
              <CopyButton value={oneTimeKey} size="sm" label={t('common.copy')} />
            </div>
          </div>
        ) : null}
      </Modal>

      {/* One-Time Bulk Keys Reveal Modal */}
      <Modal
        open={Boolean(bulkIssued)}
        onOpenChange={(open) => {
          if (!open) {
            setBulkIssued(null);
          }
        }}
        maxWidthClass="max-w-2xl"
        title={
          bulkIssued
            ? t('licenses.modal.bulkIssuedTitle', { count: bulkIssued.items.length })
            : ''
        }
        description={t('common.oneTimeWarning')}
        footer={
          <Button
            onClick={() => {
              setBulkIssued(null);
            }}
          >
            {t('common.close')}
          </Button>
        }
      >
        {bulkIssued ? (
          <div className="space-y-4">
            <div className="flex flex-wrap gap-2">
              <Button
                size="sm"
                variant="secondary"
                onClick={() => {
                  const all = bulkIssued.items.map((i) => i.licenseKey).join('\n');
                  void copyTextToClipboard(all).then((ok) => {
                    if (ok) toast.success(t('common.copied'));
                  });
                }}
              >
                {t('licenses.bulk.copyAll')}
              </Button>
              <Button size="sm" variant="outline" onClick={exportBulkCsv}>
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t('licenses.bulk.downloadCsv')}</span>
              </Button>
              <Button size="sm" variant="outline" onClick={exportBulkJson}>
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t('licenses.bulk.downloadJson')}</span>
              </Button>
            </div>
            <pre className="max-h-60 overflow-auto rounded-lg border border-border bg-background p-3 font-mono text-xs text-foreground">
              {bulkIssued.items.map((i) => i.licenseKey).join('\n')}
            </pre>
          </div>
        ) : null}
      </Modal>
    </div>
  );
}
