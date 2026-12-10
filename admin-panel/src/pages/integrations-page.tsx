import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import { toast } from 'sonner';
import {
  Edit3,
  Key,
  ListChecks,
  Plus,
  RefreshCw,
  RotateCw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Webhook as WebhookIcon,
} from 'lucide-react';
import { apiRequest, ApiError, buildApiUrl } from '@/lib/api';
import { useAuth } from '@/contexts/auth-context';
import { useI18n } from '@/i18n';
import { rbac } from '@/lib/rbac';
import { formatDateTime, truncateMiddle } from '@/lib/format';
import { parseCustomHeadersJson } from '@/lib/form-guards';
import { PageHeader } from '@/components/layout/page-header';
import { SpotlightCard } from '@/components/21st/spotlight-card';
import { ShimmerButton } from '@/components/21st/shimmer-button';
import { Button } from '@/components/ui/button';
import { Input, Label, SelectNative, Textarea } from '@/components/ui/input';
import { Checkbox, Switch } from '@/components/ui/switch';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { ConfirmDialog, Modal } from '@/components/ui/dialog';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { StatusBadge } from '@/components/ui/status-badge';
import { mapDomainStatusToVariant, translateDomainStatus } from '@/components/ui/status-helpers';
import { CopyButton } from '@/components/ui/copy-button';
import { DataTable } from '@/components/ui/data-table';
import {
  ALL_API_KEY_SCOPES,
  type ApiKeyPublicDto,
  type JwksDocument,
  type PaginationMeta,
  type ProductRecord,
  type SigningKeyPublicDto,
  type WebhookDeliveryRecord,
  type WebhookMode,
  type WebhookPublicDto,
} from '@/types/api';

const WEBHOOK_EVENT_PRESETS = [
  '*',
  'license.created',
  'license.suspended',
  'license.revoked',
  'license.banned',
  'machine.activated',
  'lease.resurrected',
  'security.anomaly.detected',
  'webhook.test',
];

function mergeWebhookEvents(selectedPresets: string[], customCsv: string): string[] {
  const custom = customCsv
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const merged = [...new Set([...selectedPresets, ...custom])];
  return merged.length > 0 ? merged : ['*'];
}

export function IntegrationsPage() {
  const { user } = useAuth();
  const { t, locale } = useI18n();
  const canManage = rbac.canManageWebhooks(user?.role);
  const isSuper = rbac.isSuperAdmin(user?.role);

  const [products, setProducts] = useState<ProductRecord[]>([]);

  // Webhooks state
  const [webhooks, setWebhooks] = useState<WebhookPublicDto[]>([]);
  const [whMeta, setWhMeta] = useState<PaginationMeta | undefined>();
  const [whPage, setWhPage] = useState(1);
  const [whSort, setWhSort] = useState('createdAt');
  const [whOrder, setWhOrder] = useState<'asc' | 'desc'>('desc');
  const [loadingWh, setLoadingWh] = useState(true);
  const [whError, setWhError] = useState<string | null>(null);

  // Create webhook state
  const [whModalOpen, setWhModalOpen] = useState(false);
  const [whName, setWhName] = useState('');
  const [whUrl, setWhUrl] = useState('');
  const [whMode, setWhMode] = useState<WebhookMode>('outbound_event');
  const [whProductId, setWhProductId] = useState('');
  const [whEvents, setWhEvents] = useState<string[]>(['*']);
  const [whCustomEvents, setWhCustomEvents] = useState('');
  const [whHeadersJson, setWhHeadersJson] = useState('');

  // Edit webhook state (PATCH /api/v1/admin/webhooks/:id)
  const [editWh, setEditWh] = useState<WebhookPublicDto | null>(null);
  const [editWhName, setEditWhName] = useState('');
  const [editWhUrl, setEditWhUrl] = useState('');
  const [editWhEvents, setEditWhEvents] = useState<string[]>([]);
  const [editWhCustomEvents, setEditWhCustomEvents] = useState('');
  const [editWhActive, setEditWhActive] = useState(true);
  const [editWhHeadersJson, setEditWhHeadersJson] = useState('');

  // Delete webhook confirm state
  const [deleteWhTarget, setDeleteWhTarget] = useState<WebhookPublicDto | null>(null);

  const [deliveriesWh, setDeliveriesWh] = useState<WebhookPublicDto | null>(null);
  const [deliveries, setDeliveries] = useState<WebhookDeliveryRecord[]>([]);

  // API keys state
  const [apiKeys, setApiKeys] = useState<ApiKeyPublicDto[]>([]);
  const [akMeta, setAkMeta] = useState<PaginationMeta | undefined>();
  const [akPage, setAkPage] = useState(1);
  const [akSort, setAkSort] = useState('createdAt');
  const [akOrder, setAkOrder] = useState<'asc' | 'desc'>('desc');
  const [loadingAk, setLoadingAk] = useState(true);
  const [akError, setAkError] = useState<string | null>(null);
  const [akModalOpen, setAkModalOpen] = useState(false);
  const [akName, setAkName] = useState('');
  const [akEnv, setAkEnv] = useState<'live' | 'test'>('live');
  const [akScopes, setAkScopes] = useState<string[]>(['licenses:verify']);
  const [akAllowedIps, setAkAllowedIps] = useState('');
  const [akProductIds, setAkProductIds] = useState<string[]>([]);
  const [akExpiresAt, setAkExpiresAt] = useState('');
  const [revokeAkTarget, setRevokeAkTarget] = useState<ApiKeyPublicDto | null>(null);

  // Signing keys & JWKS state
  const [signingKeys, setSigningKeys] = useState<SigningKeyPublicDto[]>([]);
  const [jwks, setJwks] = useState<JwksDocument | null>(null);
  const [revokeKeyTarget, setRevokeKeyTarget] = useState<SigningKeyPublicDto | null>(null);
  const [revokeReason, setRevokeReason] = useState('');

  // One-time secret display modal (strictly memory-only!)
  const [oneTimeSecret, setOneTimeSecret] = useState<{ title: string; value: string } | null>(null);
  const [oneTimeAck, setOneTimeAck] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    void apiRequest<ProductRecord[]>('/api/v1/admin/products', { query: { page: 1, limit: 200 } })
      .then((res) => setProducts(res.data))
      .catch(() => undefined);
  }, []);

  const loadWebhooks = useCallback(async () => {
    setLoadingWh(true);
    setWhError(null);
    try {
      const res = await apiRequest<WebhookPublicDto[]>('/api/v1/admin/webhooks', {
        query: { page: whPage, limit: 25, sort: whSort, order: whOrder },
      });
      setWebhooks(res.data);
      setWhMeta(res.meta);
    } catch (err) {
      setWhError(err instanceof ApiError ? err.message : t('errors.network'));
    } finally {
      setLoadingWh(false);
    }
  }, [whPage, whSort, whOrder, t]);

  const loadApiKeys = useCallback(async () => {
    setLoadingAk(true);
    setAkError(null);
    try {
      const res = await apiRequest<ApiKeyPublicDto[]>('/api/v1/admin/api-keys', {
        query: { page: akPage, limit: 25, sort: akSort, order: akOrder, includeRevoked: true },
      });
      setApiKeys(res.data);
      setAkMeta(res.meta);
    } catch (err) {
      setAkError(err instanceof ApiError ? err.message : t('errors.network'));
    } finally {
      setLoadingAk(false);
    }
  }, [akPage, akSort, akOrder, t]);

  const loadSigningKeys = useCallback(async () => {
    try {
      const [keysRes, jwksRes] = await Promise.all([
        apiRequest<SigningKeyPublicDto[]>('/api/v1/admin/signing-keys'),
        fetch(buildApiUrl('/.well-known/jwks.json')).then(
          (r) => r.json() as Promise<JwksDocument>,
        ),
      ]);
      setSigningKeys(keysRes.data);
      setJwks(jwksRes);
    } catch {
      // Ignore secondary refresh error
    }
  }, []);

  useEffect(() => {
    void loadWebhooks();
  }, [loadWebhooks]);

  useEffect(() => {
    void loadApiKeys();
  }, [loadApiKeys]);

  useEffect(() => {
    void loadSigningKeys();
  }, [loadSigningKeys]);

  const showSecretOnce = useCallback((title: string, value: string) => {
    setOneTimeAck(false);
    setOneTimeSecret({ title, value });
  }, []);

  const createHeadersCheck = useMemo(
    () => parseCustomHeadersJson(whHeadersJson),
    [whHeadersJson],
  );
  const editHeadersCheck = useMemo(
    () => parseCustomHeadersJson(editWhHeadersJson),
    [editWhHeadersJson],
  );

  const formatHeadersError = (err: 'invalid_json' | 'must_be_object' | 'invalid_entry'): string => {
    if (err === 'invalid_json') return t('integrations.webhooks.headersInvalidJson');
    if (err === 'must_be_object') return t('integrations.webhooks.headersMustBeObject');
    return t('integrations.webhooks.headersInvalidEntry');
  };

  const openCreateWebhookModal = () => {
    setWhName('');
    setWhUrl('');
    setWhMode('outbound_event');
    setWhProductId('');
    setWhEvents(['*']);
    setWhCustomEvents('');
    setWhHeadersJson('');
    setWhModalOpen(true);
  };

  const openEditWebhookModal = useCallback((wh: WebhookPublicDto) => {
    const presetSet = new Set(WEBHOOK_EVENT_PRESETS);
    const presets = wh.events.filter((e) => presetSet.has(e));
    const extras = wh.events.filter((e) => !presetSet.has(e));
    setEditWh(wh);
    setEditWhName(wh.name);
    setEditWhUrl(wh.url);
    setEditWhEvents(presets);
    setEditWhCustomEvents(extras.join(', '));
    setEditWhActive(wh.isActive);
    setEditWhHeadersJson('');
  }, []);

  const handleCreateWebhook = async (e: FormEvent) => {
    e.preventDefault();
    if (!createHeadersCheck.ok) {
      toast.error(formatHeadersError(createHeadersCheck.error));
      return;
    }
    setBusy(true);
    try {
      const body: Record<string, unknown> = {
        name: whName.trim(),
        url: whUrl.trim(),
        mode: whMode,
        productId: whProductId || null,
        events: mergeWebhookEvents(whEvents, whCustomEvents),
        isActive: true,
      };
      if (createHeadersCheck.headers !== undefined) {
        body.headers = createHeadersCheck.headers;
      }

      const res = await apiRequest<{ webhook: WebhookPublicDto; secret: string }>(
        '/api/v1/admin/webhooks',
        { method: 'POST', body },
      );
      setWhModalOpen(false);
      setWhName('');
      setWhUrl('');
      setWhCustomEvents('');
      setWhHeadersJson('');
      showSecretOnce('Webhook Signing Secret (whsec_)', res.data.secret);
      void loadWebhooks();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveEditWebhook = async (e: FormEvent) => {
    e.preventDefault();
    if (!editWh) return;
    if (!editHeadersCheck.ok) {
      toast.error(formatHeadersError(editHeadersCheck.error));
      return;
    }
    setBusy(true);
    try {
      const body: Record<string, unknown> = {
        name: editWhName.trim(),
        url: editWhUrl.trim(),
        events: mergeWebhookEvents(editWhEvents, editWhCustomEvents),
        isActive: editWhActive,
      };
      if (editHeadersCheck.headers !== undefined) {
        body.headers = editHeadersCheck.headers;
      }
      await apiRequest<WebhookPublicDto>(`/api/v1/admin/webhooks/${editWh.id}`, {
        method: 'PATCH',
        body,
      });
      toast.success('Webhook updated');
      setEditWh(null);
      void loadWebhooks();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteWebhook = async () => {
    if (!deleteWhTarget) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/admin/webhooks/${deleteWhTarget.id}`, {
        method: 'DELETE',
      });
      toast.success('Webhook deleted');
      setDeleteWhTarget(null);
      void loadWebhooks();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setBusy(false);
    }
  };

  const handleRotateWebhookSecret = useCallback(
    async (id: string) => {
      try {
        const res = await apiRequest<{ secret: string; rotateUntil: string }>(
          `/api/v1/admin/webhooks/${id}/rotate-secret`,
          { method: 'POST', body: { overlapSeconds: 86400 } },
        );
        showSecretOnce('Rotated Webhook Secret (24h dual overlap)', res.data.secret);
        void loadWebhooks();
      } catch (err) {
        toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
      }
    },
    [showSecretOnce, loadWebhooks, t],
  );

  const handleTestWebhook = useCallback(
    async (id: string) => {
      try {
        const res = await apiRequest<{
          result: { delivered: boolean; httpStatus: number | null; errorMessage: string | null };
        }>(`/api/v1/admin/webhooks/${id}/test`, { method: 'POST', body: {} });
        if (res.data.result.delivered) {
          toast.success(`Webhook delivered (HTTP ${res.data.result.httpStatus})`);
        } else {
          toast.warning(
            `Delivery failed: ${res.data.result.errorMessage ?? `HTTP ${res.data.result.httpStatus}`}`,
          );
        }
        void loadWebhooks();
      } catch (err) {
        toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
      }
    },
    [loadWebhooks, t],
  );

  const openDeliveries = useCallback(
    async (wh: WebhookPublicDto) => {
      setDeliveriesWh(wh);
      try {
        const res = await apiRequest<WebhookDeliveryRecord[]>(
          `/api/v1/admin/webhooks/${wh.id}/deliveries`,
          { query: { page: 1, limit: 50, sort: 'createdAt', order: 'desc' } },
        );
        setDeliveries(res.data);
      } catch (err) {
        toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
      }
    },
    [t],
  );

  const handleReplayDelivery = async (deliveryId: string) => {
    try {
      await apiRequest(`/api/v1/admin/webhook-deliveries/${deliveryId}/replay`, {
        method: 'POST',
        body: {},
      });
      toast.success('Delivery replayed');
      if (deliveriesWh) void openDeliveries(deliveriesWh);
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    }
  };

  const openCreateApiKeyModal = () => {
    setAkName('');
    setAkEnv('live');
    setAkScopes(['licenses:verify']);
    setAkAllowedIps('');
    setAkProductIds([]);
    setAkExpiresAt('');
    setAkModalOpen(true);
  };

  const handleCreateApiKey = async (e: FormEvent) => {
    e.preventDefault();
    if (akScopes.length === 0) {
      toast.error('Select at least one API key scope');
      return;
    }
    setBusy(true);
    try {
      const ips = akAllowedIps
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const parsedExpiry = akExpiresAt.trim() ? new Date(akExpiresAt).toISOString() : null;
      const res = await apiRequest<{ apiKey: ApiKeyPublicDto; rawKey: string }>(
        '/api/v1/admin/api-keys',
        {
          method: 'POST',
          body: {
            name: akName.trim(),
            environment: akEnv,
            scopes: akScopes,
            productIds: akProductIds.length > 0 ? akProductIds : null,
            allowedIps: ips.length > 0 ? ips : null,
            expiresAt: parsedExpiry,
          },
        },
      );
      setAkModalOpen(false);
      setAkName('');
      setAkAllowedIps('');
      setAkProductIds([]);
      setAkExpiresAt('');
      showSecretOnce('Scoped API Key (One-Time Secret)', res.data.rawKey);
      void loadApiKeys();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setBusy(false);
    }
  };

  const handleRotateApiKey = useCallback(
    async (id: string) => {
      try {
        const res = await apiRequest<{ rawKey: string }>(`/api/v1/admin/api-keys/${id}/rotate`, {
          method: 'POST',
          body: {},
        });
        showSecretOnce('Rotated Scoped API Key', res.data.rawKey);
        void loadApiKeys();
      } catch (err) {
        toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
      }
    },
    [showSecretOnce, loadApiKeys, t],
  );

  const handleRevokeApiKey = async () => {
    if (!revokeAkTarget) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/admin/api-keys/${revokeAkTarget.id}`, { method: 'DELETE' });
      toast.success('API key revoked');
      setRevokeAkTarget(null);
      void loadApiKeys();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setBusy(false);
    }
  };

  const handleRotateSigningKey = async () => {
    setBusy(true);
    try {
      const res = await apiRequest<SigningKeyPublicDto>('/api/v1/admin/signing-keys/rotate', {
        method: 'POST',
        body: { overlapSeconds: 2_592_000 },
      });
      toast.success(`New active Ed25519 key minted: ${truncateMiddle(res.data.kid, 10, 6)}`);
      void loadSigningKeys();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setBusy(false);
    }
  };

  const handleRevokeSigningKey = async () => {
    if (!revokeKeyTarget || !revokeReason.trim()) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/admin/signing-keys/${revokeKeyTarget.kid}/revoke`, {
        method: 'POST',
        body: { reason: revokeReason.trim() },
      });
      toast.success('Ed25519 signing key revoked and epoch incremented');
      setRevokeKeyTarget(null);
      setRevokeReason('');
      void loadSigningKeys();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setBusy(false);
    }
  };

  const whColumns = useMemo<ColumnDef<WebhookPublicDto, unknown>[]>(
    () => [
      {
        id: 'name',
        header: t('common.name'),
        meta: { sortKey: 'name' },
        cell: ({ row }) => (
          <div>
            <div className="font-medium text-foreground">{row.original.name}</div>
            <div className="max-w-[240px] truncate font-mono text-[11px] text-muted-foreground">
              {row.original.url}
            </div>
          </div>
        ),
      },
      {
        id: 'mode',
        header: t('integrations.col.mode'),
        meta: { sortKey: 'mode' },
        cell: ({ row }) => <StatusBadge variant="info" label={row.original.mode} />,
      },
      {
        id: 'isActive',
        header: t('common.status'),
        meta: { sortKey: 'isActive' },
        cell: ({ row }) => (
          <StatusBadge
            variant={row.original.isActive ? 'success' : 'neutral'}
            label={row.original.isActive ? t('status.active') : t('status.inactive')}
          />
        ),
      },
      {
        id: 'failureCount',
        header: t('integrations.col.failures'),
        meta: { sortKey: 'failureCount', align: 'right' },
        cell: ({ row }) => row.original.failureCount,
      },
      {
        id: 'actions',
        header: t('common.actions'),
        enableHiding: false,
        cell: ({ row }) => (
          <div className="flex flex-wrap items-center gap-1">
            <Button size="sm" variant="outline" onClick={() => void openDeliveries(row.original)}>
              <ListChecks className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t('integrations.webhooks.deliveries')}</span>
            </Button>
            {canManage ? (
              <>
                <Button
                  size="sm"
                  variant="outline"
                  aria-label={`${t('common.edit')} ${row.original.name}`}
                  title={t('common.edit')}
                  onClick={() => openEditWebhookModal(row.original)}
                >
                  <Edit3 className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  aria-label={`${t('integrations.webhooks.test')} ${row.original.name}`}
                  title={t('integrations.webhooks.test')}
                  onClick={() => void handleTestWebhook(row.original.id)}
                >
                  <Send className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  aria-label={`${t('integrations.webhooks.rotateSecret')} ${row.original.name}`}
                  title={t('integrations.webhooks.rotateSecret')}
                  onClick={() => void handleRotateWebhookSecret(row.original.id)}
                >
                  <RotateCw className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  aria-label={`${t('common.delete')} ${row.original.name}`}
                  title={t('common.delete')}
                  onClick={() => setDeleteWhTarget(row.original)}
                >
                  <Trash2 className="h-3.5 w-3.5 text-status-danger-fg" aria-hidden="true" />
                </Button>
              </>
            ) : null}
          </div>
        ),
      },
    ],
    [
      t,
      canManage,
      openDeliveries,
      openEditWebhookModal,
      handleTestWebhook,
      handleRotateWebhookSecret,
    ],
  );

  const akColumns = useMemo<ColumnDef<ApiKeyPublicDto, unknown>[]>(
    () => [
      {
        id: 'name',
        header: t('common.name'),
        meta: { sortKey: 'name' },
        cell: ({ row }) => (
          <div>
            <div className="font-medium text-foreground">{row.original.name}</div>
            <div className="font-mono text-[11px] text-muted-foreground">
              slsk_{row.original.environment}_{row.original.publicId}…
            </div>
          </div>
        ),
      },
      {
        id: 'scopes',
        header: t('integrations.col.scopes'),
        cell: ({ row }) => (
          <span className="font-mono text-[11px] text-muted-foreground">
            {row.original.scopes.slice(0, 3).join(', ')}
            {row.original.scopes.length > 3 ? ` +${row.original.scopes.length - 3}` : ''}
          </span>
        ),
      },
      {
        id: 'status',
        header: t('common.status'),
        cell: ({ row }) => (
          <StatusBadge
            variant={row.original.revokedAt ? 'danger' : 'success'}
            label={row.original.revokedAt ? t('status.revoked') : t('status.active')}
          />
        ),
      },
      {
        id: 'lastUsedAt',
        header: t('integrations.col.lastUsed'),
        meta: { sortKey: 'lastUsedAt', align: 'right' },
        cell: ({ row }) => formatDateTime(row.original.lastUsedAt, locale),
      },
      {
        id: 'actions',
        header: t('common.actions'),
        enableHiding: false,
        cell: ({ row }) => {
          const isAdminFull = row.original.scopes.includes('admin:full');
          const allowed = canManage && !row.original.revokedAt && (!isAdminFull || isSuper);
          return allowed ? (
            <div className="flex items-center gap-1">
              <Button
                size="sm"
                variant="outline"
                aria-label={`${t('integrations.apiKeys.rotate')} ${row.original.name}`}
                title={t('integrations.apiKeys.rotate')}
                onClick={() => void handleRotateApiKey(row.original.id)}
              >
                <RotateCw className="h-3.5 w-3.5" aria-hidden="true" />
              </Button>
              <Button
                size="sm"
                variant="destructive"
                onClick={() => setRevokeAkTarget(row.original)}
              >
                {t('integrations.apiKeys.revoke')}
              </Button>
            </div>
          ) : (
            <span className="text-xs text-subtle-foreground">—</span>
          );
        },
      },
    ],
    [t, locale, canManage, isSuper, handleRotateApiKey],
  );

  const toggleScope = (scope: string) => {
    setAkScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope],
    );
  };

  const toggleAkProduct = (pid: string) => {
    setAkProductIds((prev) =>
      prev.includes(pid) ? prev.filter((id) => id !== pid) : [...prev, pid],
    );
  };

  const toggleWhEvent = (ev: string) => {
    setWhEvents((prev) =>
      prev.includes(ev) ? prev.filter((item) => item !== ev) : [...prev, ev],
    );
  };

  const toggleEditWhEvent = (ev: string) => {
    setEditWhEvents((prev) =>
      prev.includes(ev) ? prev.filter((item) => item !== ev) : [...prev, ev],
    );
  };

  return (
    <div className="min-w-0 space-y-5">
      <PageHeader
        title={t('integrations.title')}
        subtitle={t('integrations.subtitle')}
        actions={
          canManage ? (
            <>
              <Button variant="outline" size="sm" onClick={openCreateApiKeyModal}>
                <Key className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t('integrations.apiKeys.create')}</span>
              </Button>
              <ShimmerButton size="sm" onClick={openCreateWebhookModal}>
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t('integrations.webhooks.create')}</span>
              </ShimmerButton>
            </>
          ) : null
        }
      />

      <Tabs defaultValue="webhooks">
        <TabsList>
          <TabsTrigger value="webhooks">
            <WebhookIcon className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t('integrations.tab.webhooks')}</span>
          </TabsTrigger>
          <TabsTrigger value="apiKeys">
            <Key className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t('integrations.tab.apiKeys')}</span>
          </TabsTrigger>
          <TabsTrigger value="signingKeys">
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t('integrations.tab.signingKeys')}</span>
          </TabsTrigger>
        </TabsList>

        <TabsContent value="webhooks">
          <DataTable
            data={webhooks}
            columns={whColumns}
            meta={whMeta}
            loading={loadingWh}
            error={whError}
            onRetry={() => void loadWebhooks()}
            sortBy={whSort}
            sortOrder={whOrder}
            onSortChange={(col, ord) => {
              setWhSort(col);
              setWhOrder(ord);
              setWhPage(1);
            }}
            onPageChange={setWhPage}
          />
        </TabsContent>

        <TabsContent value="apiKeys">
          <DataTable
            data={apiKeys}
            columns={akColumns}
            meta={akMeta}
            loading={loadingAk}
            error={akError}
            onRetry={() => void loadApiKeys()}
            sortBy={akSort}
            sortOrder={akOrder}
            onSortChange={(col, ord) => {
              setAkSort(col);
              setAkOrder(ord);
              setAkPage(1);
            }}
            onPageChange={setAkPage}
          />
        </TabsContent>

        <TabsContent value="signingKeys" className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs text-muted-foreground">
              {t('integrations.signingKeys.subtitle')}
            </div>
            <div className="flex items-center gap-2">
              <Button variant="outline" size="sm" onClick={() => void loadSigningKeys()}>
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t('common.refresh')}</span>
              </Button>
              {canManage ? (
                <Button size="sm" loading={busy} onClick={() => void handleRotateSigningKey()}>
                  <RotateCw className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{t('integrations.signingKeys.rotate')}</span>
                </Button>
              ) : null}
            </div>
          </div>

          <div className="w-full overflow-x-auto rounded-lg border border-border bg-card">
            <table className="w-full min-w-[640px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-border bg-muted/50 text-muted-foreground">
                  <th scope="col" className="px-3.5 py-2.5 font-medium">
                    {t('integrations.col.kid')}
                  </th>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">
                    {t('integrations.col.publicKey')}
                  </th>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">
                    {t('common.status')}
                  </th>
                  <th scope="col" className="px-3.5 py-2.5 text-right font-medium">
                    {t('common.createdAt')}
                  </th>
                  <th scope="col" className="px-3.5 py-2.5 text-right font-medium">
                    {t('common.actions')}
                  </th>
                </tr>
              </thead>
              <tbody>
                {signingKeys.map((sk) => (
                  <tr key={sk.id} className="border-b border-border last:border-b-0">
                    <td className="px-3.5 py-2.5 font-mono text-foreground">
                      <div className="flex items-center gap-1.5">
                        <span>{truncateMiddle(sk.kid, 12, 6)}</span>
                        <CopyButton value={sk.kid} />
                      </div>
                    </td>
                    <td className="px-3.5 py-2.5 font-mono text-muted-foreground">
                      <div className="flex items-center gap-1.5">
                        <span>{truncateMiddle(sk.publicKeyB64Url, 12, 6)}</span>
                        <CopyButton value={sk.publicKeyB64Url} />
                      </div>
                    </td>
                    <td className="px-3.5 py-2.5">
                      <StatusBadge
                        variant={mapDomainStatusToVariant(sk.status)}
                        label={translateDomainStatus(sk.status, t)}
                      />
                    </td>
                    <td className="px-3.5 py-2.5 text-right font-mono tabular-nums text-muted-foreground">
                      {formatDateTime(sk.createdAt, locale)}
                    </td>
                    <td className="px-3.5 py-2.5 text-right">
                      {canManage && sk.status !== 'revoked' ? (
                        <Button
                          size="sm"
                          variant="destructive"
                          onClick={() => {
                            setRevokeKeyTarget(sk);
                            setRevokeReason('');
                          }}
                        >
                          <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>{t('integrations.signingKeys.revoke')}</span>
                        </Button>
                      ) : (
                        <span className="text-subtle-foreground">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <SpotlightCard className="p-4">
            <div className="mb-2 flex items-center justify-between gap-2">
              <h3 className="font-mono text-xs font-semibold text-foreground">
                {t('integrations.signingKeys.jwksTitle')}
              </h3>
              {jwks ? <CopyButton value={JSON.stringify(jwks, null, 2)} label="JSON" /> : null}
            </div>
            <pre className="max-h-60 overflow-auto rounded-md border border-border bg-background p-3 font-mono text-[11px] text-muted-foreground">
              {jwks ? JSON.stringify(jwks, null, 2) : t('common.loading')}
            </pre>
          </SpotlightCard>
        </TabsContent>
      </Tabs>

      {/* Create Webhook Modal */}
      <Modal
        open={whModalOpen}
        onOpenChange={setWhModalOpen}
        maxWidthClass="max-w-xl"
        title={t('integrations.webhooks.create')}
        footer={
          <>
            <Button variant="outline" onClick={() => setWhModalOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              type="submit"
              form="create-wh-form"
              loading={busy}
              disabled={!createHeadersCheck.ok}
            >
              {t('common.create')}
            </Button>
          </>
        }
      >
        <form id="create-wh-form" onSubmit={(e) => void handleCreateWebhook(e)} className="space-y-3">
          <div className="space-y-1">
            <Label htmlFor="wh-name">{t('common.name')}</Label>
            <Input
              id="wh-name"
              required
              value={whName}
              onChange={(e) => setWhName(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="wh-url">{t('integrations.webhooks.urlLabel')}</Label>
            <Input
              id="wh-url"
              type="url"
              required
              value={whUrl}
              onChange={(e) => setWhUrl(e.target.value)}
              placeholder="https://hooks.example.com/sls"
              className="font-mono"
            />
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="wh-mode">{t('integrations.col.mode')}</Label>
              <SelectNative
                id="wh-mode"
                value={whMode}
                onChange={(e) => setWhMode(e.target.value as WebhookMode)}
              >
                <option value="outbound_event">outbound_event</option>
                <option value="client_proxy">client_proxy</option>
              </SelectNative>
            </div>
            <div className="space-y-1">
              <Label htmlFor="wh-prod">{t('integrations.webhooks.productScope')}</Label>
              <SelectNative
                id="wh-prod"
                value={whProductId}
                onChange={(e) => setWhProductId(e.target.value)}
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
            <Label>{t('integrations.webhooks.events')}</Label>
            <div className="flex flex-wrap gap-1.5">
              {WEBHOOK_EVENT_PRESETS.map((ev) => (
                <button
                  key={ev}
                  type="button"
                  aria-pressed={whEvents.includes(ev)}
                  onClick={() => toggleWhEvent(ev)}
                  className={`rounded border px-2 py-1 font-mono text-[11px] transition-colors ${
                    whEvents.includes(ev)
                      ? 'border-primary bg-primary text-primary-foreground'
                      : 'border-border bg-card text-muted-foreground hover:text-foreground'
                  }`}
                >
                  {ev}
                </button>
              ))}
            </div>
          </div>
          <div className="space-y-1">
            <Label htmlFor="wh-custom-events">{t('integrations.webhooks.customEventsLabel')}</Label>
            <Input
              id="wh-custom-events"
              value={whCustomEvents}
              onChange={(e) => setWhCustomEvents(e.target.value)}
              placeholder="custom.event.one, custom.event.two"
              className="font-mono"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="wh-headers">
              {t('integrations.webhooks.headersLabel')} ({t('common.optional')})
            </Label>
            {whMode === 'client_proxy' ? (
              <div className="rounded-md border border-status-info-border bg-status-info-bg px-2.5 py-1.5 text-[11px] text-status-info-fg">
                {t('integrations.webhooks.proxyHeadersHint')}
              </div>
            ) : null}
            <Textarea
              id="wh-headers"
              rows={3}
              value={whHeadersJson}
              onChange={(e) => setWhHeadersJson(e.target.value)}
              placeholder={t('integrations.webhooks.headersCreatePlaceholder')}
              className="font-mono text-xs"
            />
            {!createHeadersCheck.ok ? (
              <p role="alert" className="text-[11px] text-status-danger-fg">
                {formatHeadersError(createHeadersCheck.error)}
              </p>
            ) : null}
          </div>
        </form>
      </Modal>

      {/* Edit Webhook Modal (PATCH /api/v1/admin/webhooks/:id) */}
      <Modal
        open={Boolean(editWh)}
        onOpenChange={(open) => {
          if (!open) setEditWh(null);
        }}
        maxWidthClass="max-w-xl"
        title={t('integrations.webhooks.edit', { name: editWh?.name ?? '' })}
        footer={
          <>
            <Button variant="outline" onClick={() => setEditWh(null)}>
              {t('common.cancel')}
            </Button>
            <Button
              type="submit"
              form="edit-wh-form"
              loading={busy}
              disabled={!editHeadersCheck.ok || !editWhName.trim() || !editWhUrl.trim()}
            >
              {t('common.save')}
            </Button>
          </>
        }
      >
        <form id="edit-wh-form" onSubmit={(e) => void handleSaveEditWebhook(e)} className="space-y-3">
          <div className="space-y-1">
            <Label htmlFor="ewh-name">{t('common.name')}</Label>
            <Input
              id="ewh-name"
              required
              value={editWhName}
              onChange={(e) => setEditWhName(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="ewh-url">{t('integrations.webhooks.urlLabel')}</Label>
            <Input
              id="ewh-url"
              type="url"
              required
              value={editWhUrl}
              onChange={(e) => setEditWhUrl(e.target.value)}
              className="font-mono"
            />
          </div>
          <div className="flex items-center justify-between rounded-md border border-border bg-card px-3 py-2">
            <Label htmlFor="ewh-active">{t('integrations.webhooks.activeLabel')}</Label>
            <Switch
              id="ewh-active"
              aria-label={t('integrations.webhooks.activeLabel')}
              checked={editWhActive}
              onCheckedChange={setEditWhActive}
            />
          </div>
          <div className="space-y-1">
            <Label>{t('integrations.webhooks.events')}</Label>
            <div className="flex flex-wrap gap-1.5">
              {WEBHOOK_EVENT_PRESETS.map((ev) => (
                <button
                  key={ev}
                  type="button"
                  aria-pressed={editWhEvents.includes(ev)}
                  onClick={() => toggleEditWhEvent(ev)}
                  className={`rounded border px-2 py-1 font-mono text-[11px] transition-colors ${
                    editWhEvents.includes(ev)
                      ? 'border-primary bg-primary text-primary-foreground'
                      : 'border-border bg-card text-muted-foreground hover:text-foreground'
                  }`}
                >
                  {ev}
                </button>
              ))}
            </div>
          </div>
          <div className="space-y-1">
            <Label htmlFor="ewh-custom-events">
              {t('integrations.webhooks.customEventsLabel')}
            </Label>
            <Input
              id="ewh-custom-events"
              value={editWhCustomEvents}
              onChange={(e) => setEditWhCustomEvents(e.target.value)}
              placeholder="custom.event.one, custom.event.two"
              className="font-mono"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="ewh-headers">
              {t('integrations.webhooks.headersLabel')} ({t('common.optional')})
            </Label>
            {editWh?.mode === 'client_proxy' ? (
              <div className="rounded-md border border-status-info-border bg-status-info-bg px-2.5 py-1.5 text-[11px] text-status-info-fg">
                {t('integrations.webhooks.proxyHeadersHint')}
              </div>
            ) : null}
            <Textarea
              id="ewh-headers"
              rows={3}
              value={editWhHeadersJson}
              onChange={(e) => setEditWhHeadersJson(e.target.value)}
              placeholder={t('integrations.webhooks.headersEditPlaceholder')}
              className="font-mono text-xs"
            />
            {!editHeadersCheck.ok ? (
              <p role="alert" className="text-[11px] text-status-danger-fg">
                {formatHeadersError(editHeadersCheck.error)}
              </p>
            ) : null}
          </div>
        </form>
      </Modal>

      {/* Delete Webhook ConfirmDialog */}
      <ConfirmDialog
        open={Boolean(deleteWhTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteWhTarget(null);
        }}
        title={`${t('common.delete')} — ${deleteWhTarget?.name ?? ''}`}
        description={t('integrations.webhooks.deleteDesc')}
        confirmLabel={t('common.delete')}
        cancelLabel={t('common.cancel')}
        loading={busy}
        onConfirm={() => void handleDeleteWebhook()}
      />

      {/* Create Scoped API Key Modal (all 27 scopes + optional productIds & expiresAt) */}
      <Modal
        open={akModalOpen}
        onOpenChange={setAkModalOpen}
        maxWidthClass="max-w-2xl"
        title={t('integrations.apiKeys.create')}
        footer={
          <>
            <Button variant="outline" onClick={() => setAkModalOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" form="create-ak-form" loading={busy}>
              {t('integrations.apiKeys.create')}
            </Button>
          </>
        }
      >
        <form id="create-ak-form" onSubmit={(e) => void handleCreateApiKey(e)} className="space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="ak-name">{t('common.name')}</Label>
              <Input
                id="ak-name"
                required
                value={akName}
                onChange={(e) => setAkName(e.target.value)}
                placeholder="CI Verification Bot"
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="ak-env">{t('integrations.apiKeys.environment')}</Label>
              <SelectNative
                id="ak-env"
                value={akEnv}
                onChange={(e) => setAkEnv(e.target.value as 'live' | 'test')}
              >
                <option value="live">live (slsk_live_...)</option>
                <option value="test">test (slsk_test_...)</option>
              </SelectNative>
            </div>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="ak-ips">{t('integrations.apiKeys.allowedIps')}</Label>
              <Input
                id="ak-ips"
                value={akAllowedIps}
                onChange={(e) => setAkAllowedIps(e.target.value)}
                placeholder="203.0.113.10, 10.0.0.0/8"
                className="font-mono"
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="ak-expires">{t('integrations.apiKeys.expiresAt')}</Label>
              <Input
                id="ak-expires"
                type="datetime-local"
                value={akExpiresAt}
                onChange={(e) => setAkExpiresAt(e.target.value)}
                className="font-mono text-xs"
              />
            </div>
          </div>

          {products.length > 0 ? (
            <div className="space-y-1.5">
              <Label>{t('integrations.apiKeys.productRestrictions')}</Label>
              <div className="grid max-h-32 grid-cols-1 gap-1.5 overflow-y-auto rounded-lg border border-border bg-background p-2.5 sm:grid-cols-2">
                {products.map((prod) => (
                  <label
                    key={prod.id}
                    className="flex cursor-pointer items-center gap-2 rounded px-1.5 py-1 text-xs hover:bg-accent"
                  >
                    <Checkbox
                      aria-label={prod.name}
                      checked={akProductIds.includes(prod.id)}
                      onCheckedChange={() => toggleAkProduct(prod.id)}
                    />
                    <span className="truncate">{prod.name}</span>
                    <span className="ml-auto font-mono text-[10px] text-subtle-foreground">
                      {prod.slug}
                    </span>
                  </label>
                ))}
              </div>
            </div>
          ) : null}

          <div className="space-y-1.5">
            <Label>{t('integrations.apiKeys.allowlistedScopes', { count: akScopes.length })}</Label>
            <div className="grid max-h-56 grid-cols-1 gap-1.5 overflow-y-auto rounded-lg border border-border bg-background p-2.5 sm:grid-cols-2 md:grid-cols-3">
              {ALL_API_KEY_SCOPES.map((scope) => {
                const disabled = scope === 'admin:full' && !isSuper;
                const checked = akScopes.includes(scope);
                return (
                  <label
                    key={scope}
                    className={`flex cursor-pointer items-center gap-2 rounded px-1.5 py-1 font-mono text-[11px] ${
                      disabled ? 'cursor-not-allowed opacity-40' : 'hover:bg-accent'
                    }`}
                  >
                    <Checkbox
                      aria-label={scope}
                      checked={checked}
                      disabled={disabled}
                      onCheckedChange={() => toggleScope(scope)}
                    />
                    <span className="truncate">{scope}</span>
                  </label>
                );
              })}
            </div>
          </div>
        </form>
      </Modal>

      {/* Revoke API Key ConfirmDialog */}
      <ConfirmDialog
        open={Boolean(revokeAkTarget)}
        onOpenChange={(open) => {
          if (!open) setRevokeAkTarget(null);
        }}
        title={`${t('integrations.apiKeys.revoke')} — ${revokeAkTarget?.name ?? ''}`}
        description={t('integrations.apiKeys.revokeConfirmDesc')}
        confirmLabel={t('integrations.apiKeys.revoke')}
        cancelLabel={t('common.cancel')}
        loading={busy}
        onConfirm={() => void handleRevokeApiKey()}
      />

      {/* Webhook Deliveries Drawer */}
      <SlideOverDrawer
        open={Boolean(deliveriesWh)}
        onOpenChange={(open) => {
          if (!open) setDeliveriesWh(null);
        }}
        title={`${t('integrations.webhooks.deliveries')} — ${deliveriesWh?.name ?? ''}`}
        subtitle={deliveriesWh?.url}
      >
        <div className="space-y-2">
          {deliveries.length === 0 ? (
            <div className="rounded-lg border border-dashed border-border p-6 text-center text-xs text-muted-foreground">
              {t('common.noData')}
            </div>
          ) : (
            deliveries.map((d) => (
              <div
                key={d.id}
                className="space-y-1.5 rounded-lg border border-border bg-card p-3 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <StatusBadge
                      variant={mapDomainStatusToVariant(d.status)}
                      label={translateDomainStatus(d.status, t)}
                    />
                    <span className="font-mono text-foreground">{d.eventType}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-[11px] text-muted-foreground">
                      HTTP {d.httpStatus ?? '—'} · {d.latencyMs ?? 0}ms
                    </span>
                    {canManage ? (
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => void handleReplayDelivery(d.id)}
                      >
                        {t('integrations.webhooks.replay')}
                      </Button>
                    ) : null}
                  </div>
                </div>
                {d.errorMessage ? (
                  <div className="font-mono text-[11px] text-status-danger-fg">
                    {d.errorMessage}
                  </div>
                ) : null}
              </div>
            ))
          )}
        </div>
      </SlideOverDrawer>

      {/* Revoke Signing Key Confirm */}
      <ConfirmDialog
        open={Boolean(revokeKeyTarget)}
        onOpenChange={(open) => {
          if (!open) setRevokeKeyTarget(null);
        }}
        title={`${t('integrations.signingKeys.revoke')} — ${truncateMiddle(revokeKeyTarget?.kid ?? '', 10, 6)}`}
        description={t('integrations.signingKeys.revokeDesc')}
        confirmLabel={t('integrations.signingKeys.revoke')}
        cancelLabel={t('common.cancel')}
        loading={busy}
        onConfirm={() => void handleRevokeSigningKey()}
      >
        <div className="space-y-1">
          <Label htmlFor="sk-rev-reason">
            {t('common.reason')} ({t('common.required')})
          </Label>
          <Input
            id="sk-rev-reason"
            required
            value={revokeReason}
            onChange={(e) => setRevokeReason(e.target.value)}
            placeholder={t('integrations.signingKeys.revokeReasonPlaceholder')}
          />
        </div>
      </ConfirmDialog>

      {/* One-Time Secret Modal */}
      <Modal
        open={Boolean(oneTimeSecret)}
        onOpenChange={(open) => {
          if (!open && oneTimeAck) {
            setOneTimeSecret(null);
            setOneTimeAck(false);
          }
        }}
        preventClose={!oneTimeAck}
        title={oneTimeSecret?.title ?? ''}
        description={t('common.oneTimeWarning')}
        footer={
          <Button
            disabled={!oneTimeAck}
            onClick={() => {
              setOneTimeSecret(null);
              setOneTimeAck(false);
            }}
          >
            {t('common.close')}
          </Button>
        }
      >
        {oneTimeSecret ? (
          <div className="space-y-4">
            <div className="flex items-center justify-between gap-2 rounded-lg border border-status-success-border bg-status-success-bg p-3">
              <code className="break-all font-mono text-xs font-semibold text-status-success-fg">
                {oneTimeSecret.value}
              </code>
              <CopyButton value={oneTimeSecret.value} size="sm" label={t('common.copy')} />
            </div>
            <label className="flex cursor-pointer items-center gap-2 text-xs text-foreground">
              <Checkbox
                aria-label={t('common.acknowledgeSaved')}
                checked={oneTimeAck}
                onCheckedChange={setOneTimeAck}
              />
              <span>{t('common.acknowledgeSaved')}</span>
            </label>
          </div>
        ) : null}
      </Modal>
    </div>
  );
}
