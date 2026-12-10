import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import { toast } from 'sonner';
import {
  Box,
  Edit3,
  Plus,
  Power,
  ShieldAlert,
  Sliders,
  Tag,
  Trash2,
} from 'lucide-react';
import { apiRequest, ApiError } from '@/lib/api';
import { useAuth } from '@/contexts/auth-context';
import { useI18n } from '@/i18n';
import { rbac } from '@/lib/rbac';
import { formatDateTime } from '@/lib/format';
import { buildPolicyPatchPayload } from '@/lib/form-guards';
import { PageHeader } from '@/components/layout/page-header';
import { ShimmerButton } from '@/components/21st/shimmer-button';
import { Button } from '@/components/ui/button';
import { Input, Label, SelectNative, Textarea } from '@/components/ui/input';
import { Checkbox, Switch } from '@/components/ui/switch';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { ConfirmDialog, Modal } from '@/components/ui/dialog';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { StatusBadge } from '@/components/ui/status-badge';
import { mapDomainStatusToVariant, translateDomainStatus } from '@/components/ui/status-helpers';
import { DataTable } from '@/components/ui/data-table';
import type {
  CullStrategy,
  EntitlementRecord,
  EnumerationProtection,
  ExpirationBasis,
  HwidMatchingStrategy,
  HwidUniquenessStrategy,
  LeasingStrategy,
  LicensingModel,
  OverageStrategy,
  PaginationMeta,
  PolicyRecord,
  ProductRecord,
  ProductStatus,
  ResurrectionStrategy,
} from '@/types/api';

const MODELS: LicensingModel[] = [
  'PERPETUAL',
  'SUBSCRIPTION',
  'TRIAL',
  'FLOATING',
  'NODE_LOCKED',
  'METERED',
];

const EXP_BASES: ExpirationBasis[] = [
  'FROM_CREATION',
  'FROM_FIRST_VALIDATION',
  'FROM_FIRST_ACTIVATION',
  'FROM_FIRST_DOWNLOAD',
  'FROM_FIRST_USE',
];

const HWID_MATCH: HwidMatchingStrategy[] = [
  'EXACT',
  'FUZZY_MOST',
  'FUZZY_TWO',
  'LOOSE',
  'WEIGHTED_SCORE',
];

const HWID_UNIQUE: HwidUniquenessStrategy[] = [
  'UNIQUE_PER_MACHINE',
  'UNIQUE_PER_LICENSE',
  'UNIQUE_PER_POLICY',
  'UNIQUE_PER_PRODUCT',
  'UNIQUE_PER_ACCOUNT',
];

const CULL_STRATS: CullStrategy[] = ['DEACTIVATE_DEAD', 'KEEP_DEAD'];
const RES_STRATS: ResurrectionStrategy[] = [
  'NO_REVIVE',
  '1_MINUTE_REVIVE',
  '2_MINUTE_REVIVE',
  '5_MINUTE_REVIVE',
  '10_MINUTE_REVIVE',
  '15_MINUTE_REVIVE',
  'ALWAYS_REVIVE',
];
const OVERAGE_STRATS: OverageStrategy[] = [
  'NO_OVERAGE',
  'ALLOW_1_25X_OVERAGE',
  'ALLOW_1_5X_OVERAGE',
  'ALLOW_2X_OVERAGE',
];
const LEASING_STRATS: LeasingStrategy[] = ['PER_MACHINE', 'PER_INSTANCE'];

interface ProductFormState {
  id?: string;
  slug: string;
  name: string;
  description: string;
  keyPrefix: string;
  minClientVersion: string;
  latestClientVersion: string;
  blockedVersions: string;
  updateUrl: string;
  allowedBinaryHashes: string;
  enforceBinaryHash: boolean;
  enumerationProtection: EnumerationProtection;
  status: ProductStatus;
}

const EMPTY_PRODUCT_FORM: ProductFormState = {
  slug: '',
  name: '',
  description: '',
  keyPrefix: 'SLS',
  minClientVersion: '',
  latestClientVersion: '',
  blockedVersions: '',
  updateUrl: '',
  allowedBinaryHashes: '',
  enforceBinaryHash: false,
  enumerationProtection: 'STANDARD',
  status: 'active',
};

interface PolicyFormState {
  id?: string;
  productId: string;
  name: string;
  model: LicensingModel;
  durationSeconds: string;
  expirationBasis: ExpirationBasis;
  maxMachines: string;
  maxProcesses: string;
  maxCores: string;
  maxMemoryBytes: string;
  maxDiskBytes: string;
  maxUses: string;
  leaseTtlSeconds: string;
  heartbeatIntervalSeconds: string;
  cullStrategy: CullStrategy;
  resurrectionStrategy: ResurrectionStrategy;
  overageStrategy: OverageStrategy;
  leasingStrategy: LeasingStrategy;
  hwidMatchingStrategy: HwidMatchingStrategy;
  hwidUniquenessStrategy: HwidUniquenessStrategy;
  allowOffline: boolean;
  offlineCertTtlSeconds: string;
  offlineResponseTtlSeconds: string;
  allowBorrow: boolean;
  maxBorrowSeconds: string;
  blockVms: boolean;
  protected: boolean;
  maxHwidResets: string;
  hwidResetCooldownHours: string;
  rateLimitRpm: string;
  gracePeriodSeconds: string;
  entitlementIds: string[];
}

const DEFAULT_POLICY_FORM: PolicyFormState = {
  productId: '',
  name: '',
  model: 'SUBSCRIPTION',
  durationSeconds: '2592000',
  expirationBasis: 'FROM_FIRST_ACTIVATION',
  maxMachines: '2',
  maxProcesses: '',
  maxCores: '',
  maxMemoryBytes: '',
  maxDiskBytes: '',
  maxUses: '',
  leaseTtlSeconds: '600',
  heartbeatIntervalSeconds: '120',
  cullStrategy: 'DEACTIVATE_DEAD',
  resurrectionStrategy: '5_MINUTE_REVIVE',
  overageStrategy: 'NO_OVERAGE',
  leasingStrategy: 'PER_MACHINE',
  hwidMatchingStrategy: 'EXACT',
  hwidUniquenessStrategy: 'UNIQUE_PER_MACHINE',
  allowOffline: false,
  offlineCertTtlSeconds: '259200',
  offlineResponseTtlSeconds: '3600',
  allowBorrow: false,
  maxBorrowSeconds: '86400',
  blockVms: false,
  protected: false,
  maxHwidResets: '3',
  hwidResetCooldownHours: '24',
  rateLimitRpm: '',
  gracePeriodSeconds: '0',
  entitlementIds: [],
};

function policyRecordToForm(p: PolicyRecord, entitlementIds: string[]): PolicyFormState {
  return {
    id: p.id,
    productId: p.productId,
    name: p.name,
    model: p.model,
    durationSeconds: p.durationSeconds?.toString() ?? '',
    expirationBasis: p.expirationBasis,
    maxMachines: p.maxMachines?.toString() ?? '',
    maxProcesses: p.maxProcesses?.toString() ?? '',
    maxCores: p.maxCores?.toString() ?? '',
    maxMemoryBytes: p.maxMemoryBytes?.toString() ?? '',
    maxDiskBytes: p.maxDiskBytes?.toString() ?? '',
    maxUses: p.maxUses?.toString() ?? '',
    leaseTtlSeconds: String(p.leaseTtlSeconds),
    heartbeatIntervalSeconds: String(p.heartbeatIntervalSeconds),
    cullStrategy: p.cullStrategy,
    resurrectionStrategy: p.resurrectionStrategy,
    overageStrategy: p.overageStrategy,
    leasingStrategy: p.leasingStrategy,
    hwidMatchingStrategy: p.hwidMatchingStrategy,
    hwidUniquenessStrategy: p.hwidUniquenessStrategy,
    allowOffline: p.allowOffline,
    offlineCertTtlSeconds: String(p.offlineCertTtlSeconds),
    offlineResponseTtlSeconds: String(p.offlineResponseTtlSeconds),
    allowBorrow: p.allowBorrow,
    maxBorrowSeconds: String(p.maxBorrowSeconds),
    blockVms: p.blockVms,
    protected: p.protected,
    maxHwidResets: p.maxHwidResets?.toString() ?? '',
    hwidResetCooldownHours: String(p.hwidResetCooldownHours),
    rateLimitRpm: p.rateLimitRpm?.toString() ?? '',
    gracePeriodSeconds: String(p.gracePeriodSeconds),
    entitlementIds,
  };
}

export function ProductsPage() {
  const { user } = useAuth();
  const { t, locale } = useI18n();
  const canManage = rbac.canManageProducts(user?.role);

  // Products state
  const [products, setProducts] = useState<ProductRecord[]>([]);
  const [prodMeta, setProdMeta] = useState<PaginationMeta | undefined>();
  const [prodPage, setProdPage] = useState(1);
  const [prodSort, setProdSort] = useState('createdAt');
  const [prodOrder, setProdOrder] = useState<'asc' | 'desc'>('desc');
  const [loadingProds, setLoadingProds] = useState(true);
  const [prodError, setProdError] = useState<string | null>(null);

  // Policies state
  const [policies, setPolicies] = useState<PolicyRecord[]>([]);
  const [polMeta, setPolMeta] = useState<PaginationMeta | undefined>();
  const [polPage, setPolPage] = useState(1);
  const [polSort, setPolSort] = useState('createdAt');
  const [polOrder, setPolOrder] = useState<'asc' | 'desc'>('desc');
  const [loadingPols, setLoadingPols] = useState(true);
  const [polError, setPolError] = useState<string | null>(null);

  // Product modal / Delete / Kill-switch / Entitlements drawer
  const [prodModalOpen, setProdModalOpen] = useState(false);
  const [prodForm, setProdForm] = useState<ProductFormState>(EMPTY_PRODUCT_FORM);
  const [savingProd, setSavingProd] = useState(false);
  const [deleteProdTarget, setDeleteProdTarget] = useState<ProductRecord | null>(null);
  const [killTarget, setKillTarget] = useState<ProductRecord | null>(null);
  const [killMessage, setKillMessage] = useState('');
  const [killBusy, setKillBusy] = useState(false);

  const [entProduct, setEntProduct] = useState<ProductRecord | null>(null);
  const [entitlements, setEntitlements] = useState<EntitlementRecord[]>([]);
  const [entSlug, setEntSlug] = useState('');
  const [entName, setEntName] = useState('');
  const [entDesc, setEntDesc] = useState('');
  const [savingEnt, setSavingEnt] = useState(false);

  // Policy drawer & Delete
  const [polDrawerOpen, setPolDrawerOpen] = useState(false);
  const [polForm, setPolForm] = useState<PolicyFormState>(DEFAULT_POLICY_FORM);
  const [polProductEntitlements, setPolProductEntitlements] = useState<EntitlementRecord[]>([]);
  const [savingPol, setSavingPol] = useState(false);
  const [deletePolTarget, setDeletePolTarget] = useState<PolicyRecord | null>(null);

  const loadProducts = useCallback(async () => {
    setLoadingProds(true);
    setProdError(null);
    try {
      const res = await apiRequest<ProductRecord[]>('/api/v1/admin/products', {
        query: { page: prodPage, limit: 25, sort: prodSort, order: prodOrder },
      });
      setProducts(res.data);
      setProdMeta(res.meta);
    } catch (err) {
      setProdError(err instanceof ApiError ? err.message : t('errors.network'));
    } finally {
      setLoadingProds(false);
    }
  }, [prodPage, prodSort, prodOrder, t]);

  const loadPolicies = useCallback(async () => {
    setLoadingPols(true);
    setPolError(null);
    try {
      const res = await apiRequest<PolicyRecord[]>('/api/v1/admin/policies', {
        query: { page: polPage, limit: 25, sort: polSort, order: polOrder },
      });
      setPolicies(res.data);
      setPolMeta(res.meta);
    } catch (err) {
      setPolError(err instanceof ApiError ? err.message : t('errors.network'));
    } finally {
      setLoadingPols(false);
    }
  }, [polPage, polSort, polOrder, t]);

  useEffect(() => {
    void loadProducts();
  }, [loadProducts]);

  useEffect(() => {
    void loadPolicies();
  }, [loadPolicies]);

  // Fetch available product entitlements whenever Policy Drawer is open for a productId
  useEffect(() => {
    if (!polDrawerOpen || !polForm.productId) {
      setPolProductEntitlements([]);
      return;
    }
    let active = true;
    void apiRequest<EntitlementRecord[]>(
      `/api/v1/admin/products/${polForm.productId}/entitlements`,
    )
      .then((res) => {
        if (active) setPolProductEntitlements(res.data);
      })
      .catch(() => {
        if (active) setPolProductEntitlements([]);
      });
    return () => {
      active = false;
    };
  }, [polDrawerOpen, polForm.productId]);

  const openEntitlements = useCallback(
    async (prod: ProductRecord) => {
      setEntProduct(prod);
      setEntSlug('');
      setEntName('');
      setEntDesc('');
      try {
        const res = await apiRequest<EntitlementRecord[]>(
          `/api/v1/admin/products/${prod.id}/entitlements`,
        );
        setEntitlements(res.data);
      } catch (err) {
        toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
      }
    },
    [t],
  );

  const openEditPolicyDrawer = useCallback((p: PolicyRecord) => {
    setPolForm(policyRecordToForm(p, []));
    setPolDrawerOpen(true);
    void apiRequest<PolicyRecord>(`/api/v1/admin/policies/${p.id}`)
      .then((res) => {
        const ids = (res.data.entitlements ?? []).map((e) => e.entitlementId);
        setPolForm(policyRecordToForm(res.data, ids));
      })
      .catch(() => undefined);
  }, []);

  const handleSaveProduct = async (e: FormEvent) => {
    e.preventDefault();
    setSavingProd(true);
    try {
      const blockedVersions = prodForm.blockedVersions
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const allowedBinaryHashes = prodForm.allowedBinaryHashes
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);

      if (prodForm.id) {
        await apiRequest(`/api/v1/admin/products/${prodForm.id}`, {
          method: 'PATCH',
          body: {
            name: prodForm.name.trim(),
            description: prodForm.description.trim() || null,
            minClientVersion: prodForm.minClientVersion.trim() || null,
            latestClientVersion: prodForm.latestClientVersion.trim() || null,
            blockedVersions,
            updateUrl: prodForm.updateUrl.trim() || null,
            allowedBinaryHashes,
            enforceBinaryHash: prodForm.enforceBinaryHash,
            enumerationProtection: prodForm.enumerationProtection,
            status: prodForm.status,
          },
        });
        toast.success('Product updated');
      } else {
        await apiRequest('/api/v1/admin/products', {
          method: 'POST',
          body: {
            slug: prodForm.slug.trim(),
            name: prodForm.name.trim(),
            description: prodForm.description.trim() || undefined,
            keyPrefix: prodForm.keyPrefix.trim().toUpperCase(),
            minClientVersion: prodForm.minClientVersion.trim() || undefined,
            latestClientVersion: prodForm.latestClientVersion.trim() || undefined,
            blockedVersions,
            updateUrl: prodForm.updateUrl.trim() || undefined,
            allowedBinaryHashes,
            enforceBinaryHash: prodForm.enforceBinaryHash,
            enumerationProtection: prodForm.enumerationProtection,
          },
        });
        toast.success('Product created');
      }
      setProdModalOpen(false);
      void loadProducts();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setSavingProd(false);
    }
  };

  const handleDeleteProduct = async () => {
    if (!deleteProdTarget) return;
    setSavingProd(true);
    try {
      await apiRequest(`/api/v1/admin/products/${deleteProdTarget.id}`, { method: 'DELETE' });
      toast.success('Product deleted');
      setDeleteProdTarget(null);
      void loadProducts();
      void loadPolicies();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setSavingProd(false);
    }
  };

  const handleToggleKillSwitch = async () => {
    if (!killTarget) return;
    setKillBusy(true);
    try {
      const nextEnabled = !killTarget.killSwitchEnabled;
      const res = await apiRequest<{ product: ProductRecord; liveSocketsKicked: number }>(
        `/api/v1/admin/products/${killTarget.id}/kill-switch`,
        {
          method: 'POST',
          body: {
            enabled: nextEnabled,
            message: nextEnabled
              ? killMessage.trim() || 'Service temporarily halted by administrator'
              : null,
          },
        },
      );
      toast.success(
        nextEnabled
          ? `Kill-switch ENABLED (${res.data.liveSocketsKicked} live TLS sockets kicked)`
          : 'Kill-switch DISABLED',
      );
      setKillTarget(null);
      setKillMessage('');
      void loadProducts();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setKillBusy(false);
    }
  };

  const handleCreateEntitlement = async (e: FormEvent) => {
    e.preventDefault();
    if (!entProduct) return;
    setSavingEnt(true);
    try {
      await apiRequest(`/api/v1/admin/products/${entProduct.id}/entitlements`, {
        method: 'POST',
        body: {
          slug: entSlug.trim(),
          name: entName.trim(),
          description: entDesc.trim() || undefined,
        },
      });
      toast.success('Entitlement added');
      setEntSlug('');
      setEntName('');
      setEntDesc('');
      const res = await apiRequest<EntitlementRecord[]>(
        `/api/v1/admin/products/${entProduct.id}/entitlements`,
      );
      setEntitlements(res.data);
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setSavingEnt(false);
    }
  };

  const handleDeleteEntitlement = async (id: string) => {
    if (!entProduct) return;
    try {
      await apiRequest(`/api/v1/admin/entitlements/${id}`, { method: 'DELETE' });
      toast.success('Entitlement deleted');
      setEntitlements((prev) => prev.filter((e) => e.id !== id));
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    }
  };

  const togglePolicyEntitlement = (entitlementId: string) => {
    setPolForm((prev) => ({
      ...prev,
      entitlementIds: prev.entitlementIds.includes(entitlementId)
        ? prev.entitlementIds.filter((id) => id !== entitlementId)
        : [...prev.entitlementIds, entitlementId],
    }));
  };

  const handleSavePolicy = async (e: FormEvent) => {
    e.preventDefault();
    setSavingPol(true);
    try {
      const toOptInt = (v: string) => (v.trim() === '' ? null : Math.trunc(Number(v)));
      const toDefaultInt = (v: string, fallback: number) =>
        v.trim() === '' ? fallback : Math.trunc(Number(v));
      const payload = {
        productId: polForm.productId,
        name: polForm.name.trim(),
        model: polForm.model,
        durationSeconds: toOptInt(polForm.durationSeconds),
        expirationBasis: polForm.expirationBasis,
        maxMachines: toOptInt(polForm.maxMachines),
        maxProcesses: toOptInt(polForm.maxProcesses),
        maxCores: toOptInt(polForm.maxCores),
        maxMemoryBytes: toOptInt(polForm.maxMemoryBytes),
        maxDiskBytes: toOptInt(polForm.maxDiskBytes),
        maxUses: toOptInt(polForm.maxUses),
        leaseTtlSeconds: toDefaultInt(polForm.leaseTtlSeconds, 600),
        heartbeatIntervalSeconds: toDefaultInt(polForm.heartbeatIntervalSeconds, 120),
        cullStrategy: polForm.cullStrategy,
        resurrectionStrategy: polForm.resurrectionStrategy,
        overageStrategy: polForm.overageStrategy,
        leasingStrategy: polForm.leasingStrategy,
        hwidMatchingStrategy: polForm.hwidMatchingStrategy,
        hwidUniquenessStrategy: polForm.hwidUniquenessStrategy,
        allowOffline: polForm.allowOffline,
        offlineCertTtlSeconds: Math.trunc(Number(polForm.offlineCertTtlSeconds) || 259200),
        offlineResponseTtlSeconds: Math.trunc(Number(polForm.offlineResponseTtlSeconds) || 3600),
        allowBorrow: polForm.allowBorrow,
        maxBorrowSeconds: Math.trunc(Number(polForm.maxBorrowSeconds) || 86400),
        blockVms: polForm.blockVms,
        protected: polForm.protected,
        maxHwidResets: toOptInt(polForm.maxHwidResets),
        hwidResetCooldownHours: Math.trunc(Number(polForm.hwidResetCooldownHours) || 0),
        rateLimitRpm: toOptInt(polForm.rateLimitRpm),
        gracePeriodSeconds: Math.trunc(Number(polForm.gracePeriodSeconds) || 0),
        entitlementIds: polForm.entitlementIds,
      };

      if (polForm.id) {
        const patchBody = buildPolicyPatchPayload(payload);
        await apiRequest(`/api/v1/admin/policies/${polForm.id}`, {
          method: 'PATCH',
          body: patchBody,
        });
        toast.success('Policy updated');
      } else {
        await apiRequest('/api/v1/admin/policies', {
          method: 'POST',
          body: payload,
        });
        toast.success('Policy created');
      }
      setPolDrawerOpen(false);
      void loadPolicies();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setSavingPol(false);
    }
  };

  const handleDeletePolicy = async () => {
    if (!deletePolTarget) return;
    setSavingPol(true);
    try {
      await apiRequest(`/api/v1/admin/policies/${deletePolTarget.id}`, { method: 'DELETE' });
      toast.success('Policy deleted');
      setDeletePolTarget(null);
      void loadPolicies();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setSavingPol(false);
    }
  };

  const productMap = useMemo(() => new Map(products.map((p) => [p.id, p])), [products]);

  const productColumns = useMemo<ColumnDef<ProductRecord, unknown>[]>(
    () => [
      {
        id: 'name',
        header: t('common.name'),
        meta: { sortKey: 'name' },
        cell: ({ row }) => (
          <div>
            <div className="font-medium text-foreground">{row.original.name}</div>
            <div className="font-mono text-[11px] text-muted-foreground">
              {row.original.slug} · {t('products.col.prefix')} {row.original.keyPrefix}
            </div>
          </div>
        ),
      },
      {
        id: 'versions',
        header: t('products.col.semverProtection'),
        cell: ({ row }) => (
          <div className="space-y-0.5 font-mono text-[11px] text-muted-foreground">
            <div>
              {t('products.col.min')}: {row.original.minClientVersion ?? '—'} ·{' '}
              {t('products.col.latest')}: {row.original.latestClientVersion ?? '—'}
            </div>
            <div>
              {t('products.col.enum')}: {row.original.enumerationProtection}
              {row.original.enforceBinaryHash ? ` · ${t('products.col.sha256Enforced')}` : ''}
            </div>
          </div>
        ),
      },
      {
        id: 'killSwitch',
        header: t('products.killSwitch'),
        cell: ({ row }) => (
          <StatusBadge
            variant={row.original.killSwitchEnabled ? 'danger' : 'success'}
            label={
              row.original.killSwitchEnabled
                ? t('products.killSwitchOn')
                : t('products.killSwitchOff')
            }
          />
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
        id: 'actions',
        header: t('common.actions'),
        enableHiding: false,
        cell: ({ row }) => (
          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              size="sm"
              variant="outline"
              onClick={() => void openEntitlements(row.original)}
            >
              <Tag className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t('products.entitlements')}</span>
            </Button>
            {canManage ? (
              <>
                <Button
                  size="sm"
                  variant="outline"
                  aria-label={`${t('common.edit')} ${row.original.name}`}
                  title={t('common.edit')}
                  onClick={() => {
                    setProdForm({
                      id: row.original.id,
                      slug: row.original.slug,
                      name: row.original.name,
                      description: row.original.description ?? '',
                      keyPrefix: row.original.keyPrefix,
                      minClientVersion: row.original.minClientVersion ?? '',
                      latestClientVersion: row.original.latestClientVersion ?? '',
                      blockedVersions: row.original.blockedVersions.join(', '),
                      updateUrl: row.original.updateUrl ?? '',
                      allowedBinaryHashes: row.original.allowedBinaryHashes.join('\n'),
                      enforceBinaryHash: row.original.enforceBinaryHash,
                      enumerationProtection: row.original.enumerationProtection,
                      status: row.original.status,
                    });
                    setProdModalOpen(true);
                  }}
                >
                  <Edit3 className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
                <Button
                  size="sm"
                  variant={row.original.killSwitchEnabled ? 'secondary' : 'destructive'}
                  aria-label={`${t('products.killSwitch')} ${row.original.name}`}
                  title={t('products.killSwitch')}
                  onClick={() => {
                    setKillTarget(row.original);
                    setKillMessage(row.original.killSwitchMessage ?? '');
                  }}
                >
                  <Power className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  aria-label={`${t('common.delete')} ${row.original.name}`}
                  title={t('common.delete')}
                  onClick={() => setDeleteProdTarget(row.original)}
                >
                  <Trash2 className="h-3.5 w-3.5 text-status-danger-fg" aria-hidden="true" />
                </Button>
              </>
            ) : null}
          </div>
        ),
      },
    ],
    [t, canManage, openEntitlements],
  );

  const policyColumns = useMemo<ColumnDef<PolicyRecord, unknown>[]>(
    () => [
      {
        id: 'name',
        header: t('common.name'),
        meta: { sortKey: 'name' },
        cell: ({ row }) => (
          <div>
            <div className="font-medium text-foreground">{row.original.name}</div>
            <div className="text-[11px] text-muted-foreground">
              {productMap.get(row.original.productId)?.name ?? row.original.productId.slice(0, 8)}
            </div>
          </div>
        ),
      },
      {
        id: 'model',
        header: t('products.col.model'),
        meta: { sortKey: 'model' },
        cell: ({ row }) => <StatusBadge variant="info" label={row.original.model} />,
      },
      {
        id: 'limits',
        header: t('products.col.limits'),
        cell: ({ row }) => (
          <div className="font-mono text-[11px] text-muted-foreground">
            {t('products.col.seats')}: {row.original.maxMachines ?? '∞'} ·{' '}
            {row.original.hwidMatchingStrategy} ·{' '}
            {row.original.allowOffline ? t('products.col.offline') : t('products.col.online')}
            {row.original.blockVms ? ` · ${t('products.col.noVm')}` : ''}
          </div>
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
          canManage ? (
            <div className="flex items-center gap-1">
              <Button
                size="sm"
                variant="outline"
                onClick={() => openEditPolicyDrawer(row.original)}
              >
                <Edit3 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t('common.edit')}</span>
              </Button>
              <Button
                size="sm"
                variant="ghost"
                aria-label={`${t('common.delete')} ${row.original.name}`}
                title={t('common.delete')}
                onClick={() => setDeletePolTarget(row.original)}
              >
                <Trash2 className="h-3.5 w-3.5 text-status-danger-fg" aria-hidden="true" />
              </Button>
            </div>
          ) : (
            <span className="text-xs text-subtle-foreground">—</span>
          ),
      },
    ],
    [t, productMap, locale, canManage, openEditPolicyDrawer],
  );

  return (
    <div className="min-w-0 space-y-5">
      <PageHeader
        title={t('products.title')}
        subtitle={t('products.subtitle')}
        actions={
          canManage ? (
            <>
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  setPolForm({
                    ...DEFAULT_POLICY_FORM,
                    productId: products[0]?.id ?? '',
                  });
                  setPolDrawerOpen(true);
                }}
              >
                <Sliders className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t('products.createPolicy')}</span>
              </Button>
              <ShimmerButton
                size="sm"
                onClick={() => {
                  setProdForm(EMPTY_PRODUCT_FORM);
                  setProdModalOpen(true);
                }}
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t('products.createProduct')}</span>
              </ShimmerButton>
            </>
          ) : null
        }
      />

      <Tabs defaultValue="products">
        <TabsList>
          <TabsTrigger value="products">
            <Box className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t('products.tab.products')}</span>
          </TabsTrigger>
          <TabsTrigger value="policies">
            <Sliders className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t('products.tab.policies')}</span>
          </TabsTrigger>
        </TabsList>

        <TabsContent value="products">
          <DataTable
            data={products}
            columns={productColumns}
            meta={prodMeta}
            loading={loadingProds}
            error={prodError}
            onRetry={() => void loadProducts()}
            sortBy={prodSort}
            sortOrder={prodOrder}
            onSortChange={(col, ord) => {
              setProdSort(col);
              setProdOrder(ord);
              setProdPage(1);
            }}
            onPageChange={setProdPage}
          />
        </TabsContent>

        <TabsContent value="policies">
          <DataTable
            data={policies}
            columns={policyColumns}
            meta={polMeta}
            loading={loadingPols}
            error={polError}
            onRetry={() => void loadPolicies()}
            sortBy={polSort}
            sortOrder={polOrder}
            onSortChange={(col, ord) => {
              setPolSort(col);
              setPolOrder(ord);
              setPolPage(1);
            }}
            onPageChange={setPolPage}
          />
        </TabsContent>
      </Tabs>

      {/* Product Create/Edit Modal (with description & updateUrl fields) */}
      <Modal
        open={prodModalOpen}
        onOpenChange={setProdModalOpen}
        maxWidthClass="max-w-xl"
        title={
          prodForm.id
            ? t('products.editProduct', { name: prodForm.name })
            : t('products.createProduct')
        }
        footer={
          <>
            <Button variant="outline" onClick={() => setProdModalOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" form="product-form" loading={savingProd}>
              {t('common.save')}
            </Button>
          </>
        }
      >
        <form id="product-form" onSubmit={(e) => void handleSaveProduct(e)} className="space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="prod-name">{t('common.name')}</Label>
              <Input
                id="prod-name"
                required
                value={prodForm.name}
                onChange={(e) => setProdForm({ ...prodForm, name: e.target.value })}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="prod-slug">{t('products.slug')}</Label>
              <Input
                id="prod-slug"
                required
                disabled={Boolean(prodForm.id)}
                value={prodForm.slug}
                onChange={(e) => setProdForm({ ...prodForm, slug: e.target.value })}
                placeholder="my-desktop-app"
                className="font-mono"
              />
            </div>
          </div>

          <div className="space-y-1">
            <Label htmlFor="prod-desc">
              {t('common.description')} ({t('common.optional')})
            </Label>
            <Textarea
              id="prod-desc"
              rows={2}
              value={prodForm.description}
              onChange={(e) => setProdForm({ ...prodForm, description: e.target.value })}
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="space-y-1">
              <Label htmlFor="prod-prefix">{t('products.keyPrefix')}</Label>
              <Input
                id="prod-prefix"
                required
                disabled={Boolean(prodForm.id)}
                maxLength={6}
                value={prodForm.keyPrefix}
                onChange={(e) =>
                  setProdForm({ ...prodForm, keyPrefix: e.target.value.toUpperCase() })
                }
                className="font-mono uppercase"
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="prod-enum">{t('products.enumProtection')}</Label>
              <SelectNative
                id="prod-enum"
                value={prodForm.enumerationProtection}
                onChange={(e) =>
                  setProdForm({
                    ...prodForm,
                    enumerationProtection: e.target.value as EnumerationProtection,
                  })
                }
              >
                <option value="STANDARD">STANDARD</option>
                <option value="STRICT">{t('products.strictEnumOption')}</option>
              </SelectNative>
            </div>
            {prodForm.id ? (
              <div className="space-y-1">
                <Label htmlFor="prod-status">{t('common.status')}</Label>
                <SelectNative
                  id="prod-status"
                  value={prodForm.status}
                  onChange={(e) =>
                    setProdForm({ ...prodForm, status: e.target.value as ProductStatus })
                  }
                >
                  <option value="active">{t('status.active')}</option>
                  <option value="archived">{t('status.archived')}</option>
                </SelectNative>
              </div>
            ) : null}
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="prod-minv">{t('products.minVersion')}</Label>
              <Input
                id="prod-minv"
                value={prodForm.minClientVersion}
                onChange={(e) => setProdForm({ ...prodForm, minClientVersion: e.target.value })}
                placeholder="1.0.0"
                className="font-mono"
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="prod-latv">{t('products.latestVersion')}</Label>
              <Input
                id="prod-latv"
                value={prodForm.latestClientVersion}
                onChange={(e) =>
                  setProdForm({ ...prodForm, latestClientVersion: e.target.value })
                }
                placeholder="2.0.0"
                className="font-mono"
              />
            </div>
          </div>

          <div className="space-y-1">
            <Label htmlFor="prod-update-url">
              {t('products.updateUrl')} ({t('common.optional')})
            </Label>
            <Input
              id="prod-update-url"
              type="url"
              value={prodForm.updateUrl}
              onChange={(e) => setProdForm({ ...prodForm, updateUrl: e.target.value })}
              placeholder="https://updates.example.com/releases"
              className="font-mono"
            />
          </div>

          <div className="space-y-1">
            <Label htmlFor="prod-blocked">{t('products.blockedVersions')}</Label>
            <Input
              id="prod-blocked"
              value={prodForm.blockedVersions}
              onChange={(e) => setProdForm({ ...prodForm, blockedVersions: e.target.value })}
              placeholder="1.2.3, 1.2.4"
              className="font-mono"
            />
          </div>

          <div className="space-y-1">
            <Label htmlFor="prod-hashes">{t('products.allowedBinaryHashes')}</Label>
            <Textarea
              id="prod-hashes"
              value={prodForm.allowedBinaryHashes}
              onChange={(e) => setProdForm({ ...prodForm, allowedBinaryHashes: e.target.value })}
              className="font-mono text-xs"
            />
          </div>

          <div className="flex items-center justify-between rounded-md border border-border bg-card px-3 py-2">
            <Label htmlFor="prod-enforce">{t('products.enforceHash')}</Label>
            <Switch
              id="prod-enforce"
              aria-label={t('products.enforceHash')}
              checked={prodForm.enforceBinaryHash}
              onCheckedChange={(v) => setProdForm({ ...prodForm, enforceBinaryHash: v })}
            />
          </div>
        </form>
      </Modal>

      {/* Delete Product ConfirmDialog */}
      <ConfirmDialog
        open={Boolean(deleteProdTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteProdTarget(null);
        }}
        title={`${t('common.delete')} — ${deleteProdTarget?.name ?? ''}`}
        description={t('products.deleteProductDesc')}
        confirmLabel={t('common.delete')}
        cancelLabel={t('common.cancel')}
        loading={savingProd}
        onConfirm={() => void handleDeleteProduct()}
      />

      {/* Delete Policy ConfirmDialog */}
      <ConfirmDialog
        open={Boolean(deletePolTarget)}
        onOpenChange={(open) => {
          if (!open) setDeletePolTarget(null);
        }}
        title={`${t('common.delete')} — ${deletePolTarget?.name ?? ''}`}
        description={t('products.deletePolicyDesc')}
        confirmLabel={t('common.delete')}
        cancelLabel={t('common.cancel')}
        loading={savingPol}
        onConfirm={() => void handleDeletePolicy()}
      />

      {/* Emergency Kill-Switch ConfirmDialog */}
      <ConfirmDialog
        open={Boolean(killTarget)}
        onOpenChange={(open) => {
          if (!open) setKillTarget(null);
        }}
        title={`${t('products.killSwitch')} — ${killTarget?.name ?? ''}`}
        description={
          killTarget?.killSwitchEnabled
            ? t('products.killSwitchDisableDesc')
            : t('products.killSwitchConfirm')
        }
        confirmLabel={
          killTarget?.killSwitchEnabled
            ? t('products.killSwitchDisableBtn')
            : t('products.killSwitchActivateBtn')
        }
        cancelLabel={t('common.cancel')}
        destructive={!killTarget?.killSwitchEnabled}
        loading={killBusy}
        onConfirm={() => void handleToggleKillSwitch()}
      >
        {killTarget && !killTarget.killSwitchEnabled ? (
          <div className="space-y-1.5">
            <Label htmlFor="kill-msg">{t('products.killSwitchMessageLabel')}</Label>
            <Input
              id="kill-msg"
              value={killMessage}
              onChange={(e) => setKillMessage(e.target.value)}
              placeholder={t('products.killSwitchMessagePlaceholder')}
            />
          </div>
        ) : (
          <div className="flex items-center gap-2 rounded-md border border-status-warning-border bg-status-warning-bg p-2.5 text-xs text-status-warning-fg">
            <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>
              {t('products.killSwitchCurrentMsg', {
                msg: killTarget?.killSwitchMessage ?? t('common.none'),
              })}
            </span>
          </div>
        )}
      </ConfirmDialog>

      {/* Entitlements Drawer */}
      <SlideOverDrawer
        open={Boolean(entProduct)}
        onOpenChange={(open) => {
          if (!open) setEntProduct(null);
        }}
        title={`${t('products.entitlements')} — ${entProduct?.name ?? ''}`}
        subtitle={entProduct?.slug}
      >
        <div className="space-y-4">
          {canManage ? (
            <form
              onSubmit={(e) => void handleCreateEntitlement(e)}
              className="space-y-2.5 rounded-lg border border-border bg-card p-3.5"
            >
              <div className="text-xs font-semibold text-foreground">
                {t('products.addEntitlement')}
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <Input
                  required
                  placeholder={t('products.entitlementSlugPlaceholder')}
                  value={entSlug}
                  onChange={(e) => setEntSlug(e.target.value)}
                  className="font-mono"
                />
                <Input
                  required
                  placeholder={t('products.entitlementNamePlaceholder')}
                  value={entName}
                  onChange={(e) => setEntName(e.target.value)}
                />
              </div>
              <Input
                placeholder={t('common.description')}
                value={entDesc}
                onChange={(e) => setEntDesc(e.target.value)}
              />
              <Button type="submit" size="sm" loading={savingEnt}>
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t('products.addEntitlement')}</span>
              </Button>
            </form>
          ) : null}

          <div className="space-y-2">
            {entitlements.length === 0 ? (
              <div className="rounded-lg border border-dashed border-border p-6 text-center text-xs text-muted-foreground">
                {t('common.noData')}
              </div>
            ) : (
              entitlements.map((ent) => (
                <div
                  key={ent.id}
                  className="flex items-center justify-between gap-2 rounded-lg border border-border bg-card px-3.5 py-2.5 text-xs"
                >
                  <div>
                    <div className="font-medium text-foreground">{ent.name}</div>
                    <div className="font-mono text-[11px] text-muted-foreground">{ent.slug}</div>
                  </div>
                  {canManage ? (
                    <button
                      type="button"
                      aria-label={t('products.deleteEntitlementAria', { slug: ent.slug })}
                      title={t('common.delete')}
                      onClick={() => void handleDeleteEntitlement(ent.id)}
                      className="rounded p-1 text-muted-foreground hover:bg-accent hover:text-status-danger-fg"
                    >
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  ) : null}
                </div>
              ))
            )}
          </div>
        </div>
      </SlideOverDrawer>

      {/* Policy Create / Edit Drawer (ALL knobs + immutable model + entitlementIds) */}
      <SlideOverDrawer
        open={polDrawerOpen}
        onOpenChange={setPolDrawerOpen}
        title={
          polForm.id
            ? t('products.editPolicy', { name: polForm.name })
            : t('products.createPolicy')
        }
        footer={
          <>
            <Button variant="outline" onClick={() => setPolDrawerOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" form="policy-editor-form" loading={savingPol}>
              {t('common.save')}
            </Button>
          </>
        }
      >
        <form
          id="policy-editor-form"
          onSubmit={(e) => void handleSavePolicy(e)}
          className="space-y-3.5"
        >
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="pol-prod">{t('common.product')}</Label>
              <SelectNative
                id="pol-prod"
                required
                disabled={Boolean(polForm.id)}
                value={polForm.productId}
                onChange={(e) =>
                  setPolForm({ ...polForm, productId: e.target.value, entitlementIds: [] })
                }
              >
                {products.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </SelectNative>
            </div>
            <div className="space-y-1">
              <Label htmlFor="pol-name">{t('common.name')}</Label>
              <Input
                id="pol-name"
                required
                value={polForm.name}
                onChange={(e) => setPolForm({ ...polForm, name: e.target.value })}
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="pol-model">{t('products.policy.model')}</Label>
              <SelectNative
                id="pol-model"
                disabled={Boolean(polForm.id)}
                value={polForm.model}
                onChange={(e) =>
                  setPolForm({ ...polForm, model: e.target.value as LicensingModel })
                }
              >
                {MODELS.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </SelectNative>
              {polForm.id ? (
                <p className="text-[11px] text-muted-foreground">
                  {t('products.policy.modelImmutableHint')}
                </p>
              ) : null}
            </div>
            <div className="space-y-1">
              <Label htmlFor="pol-basis">{t('products.policy.expirationBasis')}</Label>
              <SelectNative
                id="pol-basis"
                value={polForm.expirationBasis}
                onChange={(e) =>
                  setPolForm({ ...polForm, expirationBasis: e.target.value as ExpirationBasis })
                }
              >
                {EXP_BASES.map((b) => (
                  <option key={b} value={b}>
                    {b}
                  </option>
                ))}
              </SelectNative>
            </div>
          </div>

          {/* Core Limits & Timers */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="pol-dur">{t('products.policy.durationSeconds')}</Label>
              <Input
                id="pol-dur"
                type="number"
                min={1}
                value={polForm.durationSeconds}
                onChange={(e) => setPolForm({ ...polForm, durationSeconds: e.target.value })}
                placeholder={t('common.perpetual')}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="pol-maxm">{t('products.policy.maxMachines')}</Label>
              <Input
                id="pol-maxm"
                type="number"
                min={1}
                value={polForm.maxMachines}
                onChange={(e) => setPolForm({ ...polForm, maxMachines: e.target.value })}
                placeholder={t('common.unlimited')}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="pol-maxu">{t('products.policy.maxUses')}</Label>
              <Input
                id="pol-maxu"
                type="number"
                min={1}
                value={polForm.maxUses}
                onChange={(e) => setPolForm({ ...polForm, maxUses: e.target.value })}
                placeholder={t('common.unlimited')}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="pol-rate-limit">{t('products.policy.rateLimitRpm')}</Label>
              <Input
                id="pol-rate-limit"
                type="number"
                min={1}
                max={100000}
                value={polForm.rateLimitRpm}
                onChange={(e) => setPolForm({ ...polForm, rateLimitRpm: e.target.value })}
                placeholder={t('common.unlimited')}
              />
            </div>
          </div>

          {/* Hardware Constraints */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="pol-max-proc">{t('products.policy.maxProcesses')}</Label>
              <Input
                id="pol-max-proc"
                type="number"
                min={1}
                max={100000}
                value={polForm.maxProcesses}
                onChange={(e) => setPolForm({ ...polForm, maxProcesses: e.target.value })}
                placeholder={t('common.unlimited')}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="pol-max-cores">{t('products.policy.maxCores')}</Label>
              <Input
                id="pol-max-cores"
                type="number"
                min={1}
                max={1000000}
                value={polForm.maxCores}
                onChange={(e) => setPolForm({ ...polForm, maxCores: e.target.value })}
                placeholder={t('common.unlimited')}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="pol-max-mem">{t('products.policy.maxMemoryBytes')}</Label>
              <Input
                id="pol-max-mem"
                type="number"
                min={1}
                value={polForm.maxMemoryBytes}
                onChange={(e) => setPolForm({ ...polForm, maxMemoryBytes: e.target.value })}
                placeholder={t('common.unlimited')}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="pol-max-disk">{t('products.policy.maxDiskBytes')}</Label>
              <Input
                id="pol-max-disk"
                type="number"
                min={1}
                value={polForm.maxDiskBytes}
                onChange={(e) => setPolForm({ ...polForm, maxDiskBytes: e.target.value })}
                placeholder={t('common.unlimited')}
              />
            </div>
          </div>

          {/* Lease, Heartbeat, Offline, Borrow & HWID Quotas */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="pol-lease">{t('products.policy.leaseTtlSeconds')}</Label>
              <Input
                id="pol-lease"
                type="number"
                min={1}
                value={polForm.leaseTtlSeconds}
                onChange={(e) => setPolForm({ ...polForm, leaseTtlSeconds: e.target.value })}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="pol-hb">{t('products.policy.heartbeatIntervalSeconds')}</Label>
              <Input
                id="pol-hb"
                type="number"
                min={1}
                value={polForm.heartbeatIntervalSeconds}
                onChange={(e) =>
                  setPolForm({ ...polForm, heartbeatIntervalSeconds: e.target.value })
                }
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="pol-grace">{t('products.policy.gracePeriodSeconds')}</Label>
              <Input
                id="pol-grace"
                type="number"
                min={0}
                value={polForm.gracePeriodSeconds}
                onChange={(e) => setPolForm({ ...polForm, gracePeriodSeconds: e.target.value })}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="pol-max-borrow">{t('products.policy.maxBorrowSeconds')}</Label>
              <Input
                id="pol-max-borrow"
                type="number"
                min={60}
                value={polForm.maxBorrowSeconds}
                onChange={(e) => setPolForm({ ...polForm, maxBorrowSeconds: e.target.value })}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="pol-off-cert-ttl">{t('products.policy.offlineCertTtlSeconds')}</Label>
              <Input
                id="pol-off-cert-ttl"
                type="number"
                min={60}
                value={polForm.offlineCertTtlSeconds}
                onChange={(e) => setPolForm({ ...polForm, offlineCertTtlSeconds: e.target.value })}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="pol-off-resp-ttl">
                {t('products.policy.offlineResponseTtlSeconds')}
              </Label>
              <Input
                id="pol-off-resp-ttl"
                type="number"
                min={60}
                value={polForm.offlineResponseTtlSeconds}
                onChange={(e) =>
                  setPolForm({ ...polForm, offlineResponseTtlSeconds: e.target.value })
                }
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="pol-max-hwid-resets">{t('products.policy.maxHwidResets')}</Label>
              <Input
                id="pol-max-hwid-resets"
                type="number"
                min={0}
                max={10000}
                value={polForm.maxHwidResets}
                onChange={(e) => setPolForm({ ...polForm, maxHwidResets: e.target.value })}
                placeholder={t('common.unlimited')}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="pol-hwid-cooldown">
                {t('products.policy.hwidResetCooldownHours')}
              </Label>
              <Input
                id="pol-hwid-cooldown"
                type="number"
                min={0}
                max={8760}
                value={polForm.hwidResetCooldownHours}
                onChange={(e) =>
                  setPolForm({ ...polForm, hwidResetCooldownHours: e.target.value })
                }
              />
            </div>
          </div>

          {/* Strategies */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="pol-hwid-m">{t('products.policy.hwidMatching')}</Label>
              <SelectNative
                id="pol-hwid-m"
                value={polForm.hwidMatchingStrategy}
                onChange={(e) =>
                  setPolForm({
                    ...polForm,
                    hwidMatchingStrategy: e.target.value as HwidMatchingStrategy,
                  })
                }
              >
                {HWID_MATCH.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </SelectNative>
            </div>
            <div className="space-y-1">
              <Label htmlFor="pol-hwid-u">{t('products.policy.hwidUniqueness')}</Label>
              <SelectNative
                id="pol-hwid-u"
                value={polForm.hwidUniquenessStrategy}
                onChange={(e) =>
                  setPolForm({
                    ...polForm,
                    hwidUniquenessStrategy: e.target.value as HwidUniquenessStrategy,
                  })
                }
              >
                {HWID_UNIQUE.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </SelectNative>
            </div>
            <div className="space-y-1">
              <Label htmlFor="pol-cull">{t('products.policy.cullStrategy')}</Label>
              <SelectNative
                id="pol-cull"
                value={polForm.cullStrategy}
                onChange={(e) =>
                  setPolForm({ ...polForm, cullStrategy: e.target.value as CullStrategy })
                }
              >
                {CULL_STRATS.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </SelectNative>
            </div>
            <div className="space-y-1">
              <Label htmlFor="pol-res">{t('products.policy.resurrectionStrategy')}</Label>
              <SelectNative
                id="pol-res"
                value={polForm.resurrectionStrategy}
                onChange={(e) =>
                  setPolForm({
                    ...polForm,
                    resurrectionStrategy: e.target.value as ResurrectionStrategy,
                  })
                }
              >
                {RES_STRATS.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </SelectNative>
            </div>
            <div className="space-y-1">
              <Label htmlFor="pol-over">{t('products.policy.overageStrategy')}</Label>
              <SelectNative
                id="pol-over"
                value={polForm.overageStrategy}
                onChange={(e) =>
                  setPolForm({ ...polForm, overageStrategy: e.target.value as OverageStrategy })
                }
              >
                {OVERAGE_STRATS.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </SelectNative>
            </div>
            <div className="space-y-1">
              <Label htmlFor="pol-ls">{t('products.policy.leasingStrategy')}</Label>
              <SelectNative
                id="pol-ls"
                value={polForm.leasingStrategy}
                onChange={(e) =>
                  setPolForm({ ...polForm, leasingStrategy: e.target.value as LeasingStrategy })
                }
              >
                {LEASING_STRATS.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </SelectNative>
            </div>
          </div>

          {/* Boolean Toggles */}
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {(
              [
                ['allowOffline', t('products.policy.allowOffline')],
                ['allowBorrow', t('products.policy.allowBorrow')],
                ['blockVms', t('products.policy.blockVms')],
                ['protected', t('products.policy.protected')],
              ] as const
            ).map(([field, label]) => (
              <div
                key={field}
                className="flex items-center justify-between gap-2 rounded-md border border-border bg-card px-3 py-2"
              >
                <Label htmlFor={`pol-${field}`}>{label}</Label>
                <Switch
                  id={`pol-${field}`}
                  aria-label={label}
                  checked={polForm[field]}
                  onCheckedChange={(v) => setPolForm({ ...polForm, [field]: v })}
                />
              </div>
            ))}
          </div>

          {/* Policy-Level Entitlements */}
          <div className="space-y-1.5">
            <Label>{t('products.policy.entitlements')}</Label>
            {polProductEntitlements.length === 0 ? (
              <div className="rounded-md border border-dashed border-border px-3 py-2.5 text-xs text-muted-foreground">
                {t('products.policy.noEntitlements')}
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-1.5 rounded-lg border border-border bg-background p-2.5 sm:grid-cols-2">
                {polProductEntitlements.map((ent) => (
                  <label
                    key={ent.id}
                    className="flex cursor-pointer items-center gap-2 rounded px-1.5 py-1 text-xs hover:bg-accent"
                  >
                    <Checkbox
                      aria-label={ent.name}
                      checked={polForm.entitlementIds.includes(ent.id)}
                      onCheckedChange={() => togglePolicyEntitlement(ent.id)}
                    />
                    <span className="truncate text-foreground">{ent.name}</span>
                    <span className="ml-auto font-mono text-[10px] text-subtle-foreground">
                      {ent.slug}
                    </span>
                  </label>
                ))}
              </div>
            )}
          </div>
        </form>
      </SlideOverDrawer>
    </div>
  );
}
