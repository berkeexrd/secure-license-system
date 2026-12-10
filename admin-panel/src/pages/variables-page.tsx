import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import { toast } from 'sonner';
import { Edit3, Eye, EyeOff, Lock, Plus, Trash2 } from 'lucide-react';
import { apiRequest, ApiError } from '@/lib/api';
import { useAuth } from '@/contexts/auth-context';
import { useI18n } from '@/i18n';
import { rbac } from '@/lib/rbac';
import { formatDateTime } from '@/lib/format';
import { buildVariablePatchPayload } from '@/lib/form-guards';
import { PageHeader } from '@/components/layout/page-header';
import { ShimmerButton } from '@/components/21st/shimmer-button';
import { Button } from '@/components/ui/button';
import { Input, Label, SelectNative, Textarea } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import { ConfirmDialog, Modal } from '@/components/ui/dialog';
import { StatusBadge } from '@/components/ui/status-badge';
import { CopyButton } from '@/components/ui/copy-button';
import { DataTable, type ActiveFilterChip } from '@/components/ui/data-table';
import type {
  PaginationMeta,
  ProductRecord,
  RuntimeVariableDto,
  VariableScope,
} from '@/types/api';

const SCOPES: VariableScope[] = ['product', 'policy', 'license', 'user'];

export function VariablesPage() {
  const { user } = useAuth();
  const { t, locale } = useI18n();
  const canManage = rbac.canManageVariables(user?.role);
  const canReveal = rbac.canRevealVariables(user?.role);

  const [products, setProducts] = useState<ProductRecord[]>([]);
  const [variables, setVariables] = useState<RuntimeVariableDto[]>([]);
  const [meta, setMeta] = useState<PaginationMeta | undefined>();
  const [page, setPage] = useState(1);
  const [sortBy, setSortBy] = useState('varKey');
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('asc');
  const [productFilter, setProductFilter] = useState('');
  const [scopeFilter, setScopeFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Strictly memory-only revealed secret values (auto-cleared on unmount / hide / edit)
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [revealingId, setRevealingId] = useState<string | null>(null);

  // Create modal state (strictly isolated from Edit state)
  const [createOpen, setCreateOpen] = useState(false);
  const [formProductId, setFormProductId] = useState('');
  const [formScope, setFormScope] = useState<VariableScope>('product');
  const [formScopeId, setFormScopeId] = useState('');
  const [formKey, setFormKey] = useState('');
  const [formValue, setFormValue] = useState('');
  const [formIsSecret, setFormIsSecret] = useState(false);
  const [formEnt, setFormEnt] = useState('');

  // Edit modal state (PATCH /api/v1/admin/variables/:id)
  const [editTarget, setEditTarget] = useState<RuntimeVariableDto | null>(null);
  const [editValue, setEditValue] = useState('');
  const [editIsSecret, setEditIsSecret] = useState(false);
  const [editEnt, setEditEnt] = useState('');

  const [saving, setSaving] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<RuntimeVariableDto | null>(null);

  useEffect(() => {
    void apiRequest<ProductRecord[]>('/api/v1/admin/products', { query: { page: 1, limit: 200 } })
      .then((res) => {
        setProducts(res.data);
        if (res.data[0]) {
          setFormProductId(res.data[0].id);
          setFormScopeId(res.data[0].id);
        }
      })
      .catch(() => undefined);
  }, []);

  const loadVariables = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<RuntimeVariableDto[]>('/api/v1/admin/variables', {
        query: {
          page,
          limit: 25,
          sort: sortBy,
          order: sortOrder,
          productId: productFilter || undefined,
          scope: scopeFilter || undefined,
        },
      });
      setVariables(res.data);
      setMeta(res.meta);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('errors.network'));
    } finally {
      setLoading(false);
    }
  }, [page, sortBy, sortOrder, productFilter, scopeFilter, t]);

  useEffect(() => {
    void loadVariables();
  }, [loadVariables]);

  const handleReveal = useCallback(
    async (v: RuntimeVariableDto) => {
      if (revealed[v.id] !== undefined) {
        setRevealed((prev) => {
          const next = { ...prev };
          delete next[v.id];
          return next;
        });
        return;
      }
      setRevealingId(v.id);
      try {
        const res = await apiRequest<{ value: string }>(`/api/v1/admin/variables/${v.id}/reveal`, {
          method: 'POST',
          body: {},
        });
        setRevealed((prev) => ({ ...prev, [v.id]: res.data.value }));
        toast.info('Secret revealed (audited in tamper-evident log)');
      } catch (err) {
        toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
      } finally {
        setRevealingId(null);
      }
    },
    [revealed, t],
  );

  const openEditModal = useCallback((v: RuntimeVariableDto) => {
    setEditTarget(v);
    // Keep existing secret value blank by default so encrypted value is preserved unless replaced
    setEditValue(v.isSecret ? '' : v.value);
    setEditIsSecret(v.isSecret);
    setEditEnt(v.requiredEntitlement ?? '');
  }, []);

  const editValidation = useMemo(() => {
    if (!editTarget) return null;
    return buildVariablePatchPayload(
      {
        value: editTarget.value,
        isSecret: editTarget.isSecret,
        requiredEntitlement: editTarget.requiredEntitlement,
      },
      {
        value: editValue,
        isSecret: editIsSecret,
        requiredEntitlement: editEnt,
      },
    );
  }, [editTarget, editValue, editIsSecret, editEnt]);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    if (!formProductId || !formKey.trim()) return;
    setSaving(true);
    try {
      const resolvedScopeId =
        formScope === 'product' ? formProductId : formScopeId.trim() || formProductId;
      await apiRequest('/api/v1/admin/variables', {
        method: 'POST',
        body: {
          productId: formProductId,
          scope: formScope,
          scopeId: resolvedScopeId,
          varKey: formKey.trim(),
          value: formValue,
          isSecret: formIsSecret,
          requiredEntitlement: formEnt.trim() || undefined,
        },
      });
      toast.success('Runtime variable saved');
      setCreateOpen(false);
      setFormKey('');
      setFormValue('');
      setFormEnt('');
      setFormIsSecret(false);
      void loadVariables();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setSaving(false);
    }
  };

  const handleSaveEdit = async (e: FormEvent) => {
    e.preventDefault();
    if (!editTarget || !editValidation || !editValidation.ok) return;
    setSaving(true);
    try {
      await apiRequest<RuntimeVariableDto>(`/api/v1/admin/variables/${editTarget.id}`, {
        method: 'PATCH',
        body: editValidation.payload,
      });
      setRevealed((prev) => {
        if (prev[editTarget.id] === undefined) return prev;
        const next = { ...prev };
        delete next[editTarget.id];
        return next;
      });
      toast.success('Runtime variable updated');
      setEditTarget(null);
      void loadVariables();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setSaving(true);
    try {
      await apiRequest(`/api/v1/admin/variables/${deleteTarget.id}`, { method: 'DELETE' });
      setRevealed((prev) => {
        if (prev[deleteTarget.id] === undefined) return prev;
        const next = { ...prev };
        delete next[deleteTarget.id];
        return next;
      });
      toast.success('Variable deleted');
      setDeleteTarget(null);
      void loadVariables();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setSaving(false);
    }
  };

  const columns = useMemo<ColumnDef<RuntimeVariableDto, unknown>[]>(
    () => [
      {
        id: 'varKey',
        header: t('variables.col.key'),
        meta: { sortKey: 'varKey' },
        cell: ({ row }) => (
          <div className="flex items-center gap-2">
            <span className="font-mono text-xs font-semibold text-foreground">
              {row.original.varKey}
            </span>
            {row.original.isSecret ? (
              <StatusBadge variant="warning" icon={Lock} label={t('variables.secretBadge')} />
            ) : null}
          </div>
        ),
      },
      {
        id: 'scope',
        header: t('variables.col.scope'),
        meta: { sortKey: 'scope' },
        cell: ({ row }) => <StatusBadge variant="info" label={row.original.scope} />,
      },
      {
        id: 'value',
        header: t('variables.col.value'),
        cell: ({ row }) => {
          const v = row.original;
          const isShown = revealed[v.id] !== undefined;
          const displayVal = v.isSecret ? (isShown ? revealed[v.id] : '••••••••') : v.value;
          return (
            <div className="flex items-center gap-2">
              <code className="max-w-[220px] truncate font-mono text-xs text-foreground">
                {displayVal}
              </code>
              {!v.isSecret || isShown ? <CopyButton value={displayVal ?? ''} /> : null}
              {v.isSecret && canReveal ? (
                <Button
                  size="sm"
                  variant="outline"
                  loading={revealingId === v.id}
                  onClick={() => void handleReveal(v)}
                >
                  {isShown ? (
                    <>
                      <EyeOff className="h-3 w-3" aria-hidden="true" />
                      <span>{t('variables.hide')}</span>
                    </>
                  ) : (
                    <>
                      <Eye className="h-3 w-3" aria-hidden="true" />
                      <span>{t('variables.reveal')}</span>
                    </>
                  )}
                </Button>
              ) : null}
            </div>
          );
        },
      },
      {
        id: 'entitlement',
        header: t('variables.col.entitlement'),
        cell: ({ row }) => (
          <span className="font-mono text-xs text-muted-foreground">
            {row.original.requiredEntitlement ?? '—'}
          </span>
        ),
      },
      {
        id: 'updatedAt',
        header: t('common.updatedAt'),
        meta: { sortKey: 'updatedAt', align: 'right' },
        cell: ({ row }) => formatDateTime(row.original.updatedAt, locale),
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
                aria-label={`${t('common.edit')} ${row.original.varKey}`}
                title={t('common.edit')}
                onClick={() => openEditModal(row.original)}
              >
                <Edit3 className="h-3.5 w-3.5" aria-hidden="true" />
              </Button>
              <Button
                size="sm"
                variant="ghost"
                aria-label={`${t('common.delete')} ${row.original.varKey}`}
                title={t('common.delete')}
                onClick={() => setDeleteTarget(row.original)}
              >
                <Trash2 className="h-3.5 w-3.5 text-status-danger-fg" aria-hidden="true" />
              </Button>
            </div>
          ) : (
            <span className="text-xs text-subtle-foreground">—</span>
          ),
      },
    ],
    [t, locale, revealed, revealingId, canReveal, canManage, handleReveal, openEditModal],
  );

  const chips: ActiveFilterChip[] = [];
  if (productFilter) {
    chips.push({
      key: 'product',
      label: `${t('common.product')}: ${products.find((p) => p.id === productFilter)?.name ?? productFilter}`,
      onRemove: () => {
        setProductFilter('');
        setPage(1);
      },
    });
  }
  if (scopeFilter) {
    chips.push({
      key: 'scope',
      label: `${t('variables.col.scope')}: ${scopeFilter}`,
      onRemove: () => {
        setScopeFilter('');
        setPage(1);
      },
    });
  }

  return (
    <div className="min-w-0 space-y-5">
      <PageHeader
        title={t('variables.title')}
        subtitle={t('variables.subtitle')}
        actions={
          canManage ? (
            <ShimmerButton size="sm" onClick={() => setCreateOpen(true)}>
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t('variables.create')}</span>
            </ShimmerButton>
          ) : null
        }
      />

      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
        <SelectNative
          aria-label={t('common.product')}
          value={productFilter}
          onChange={(e) => {
            setProductFilter(e.target.value);
            setPage(1);
          }}
        >
          <option value="">
            {t('common.all')} — {t('common.product')}
          </option>
          {products.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </SelectNative>
        <SelectNative
          aria-label={t('variables.col.scope')}
          value={scopeFilter}
          onChange={(e) => {
            setScopeFilter(e.target.value);
            setPage(1);
          }}
        >
          <option value="">
            {t('common.all')} — {t('variables.col.scope')}
          </option>
          {SCOPES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </SelectNative>
      </div>

      <DataTable
        data={variables}
        columns={columns}
        meta={meta}
        loading={loading}
        error={error}
        onRetry={() => void loadVariables()}
        sortBy={sortBy}
        sortOrder={sortOrder}
        onSortChange={(col, ord) => {
          setSortBy(col);
          setSortOrder(ord);
          setPage(1);
        }}
        onPageChange={setPage}
        filterChips={chips}
        onClearFilters={() => {
          setProductFilter('');
          setScopeFilter('');
          setPage(1);
        }}
      />

      {/* Create Variable Modal */}
      <Modal
        open={createOpen}
        onOpenChange={setCreateOpen}
        title={t('variables.create')}
        footer={
          <>
            <Button variant="outline" onClick={() => setCreateOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" form="create-var-form" loading={saving}>
              {t('common.save')}
            </Button>
          </>
        }
      >
        <form id="create-var-form" onSubmit={(e) => void handleCreate(e)} className="space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="v-prod">{t('common.product')}</Label>
              <SelectNative
                id="v-prod"
                required
                value={formProductId}
                onChange={(e) => {
                  setFormProductId(e.target.value);
                  if (formScope === 'product') setFormScopeId(e.target.value);
                }}
              >
                {products.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </SelectNative>
            </div>
            <div className="space-y-1">
              <Label htmlFor="v-scope">{t('variables.col.scope')}</Label>
              <SelectNative
                id="v-scope"
                value={formScope}
                onChange={(e) => {
                  const next = e.target.value as VariableScope;
                  setFormScope(next);
                  if (next === 'product') setFormScopeId(formProductId);
                }}
              >
                {SCOPES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </SelectNative>
            </div>
          </div>

          {formScope !== 'product' ? (
            <div className="space-y-1">
              <Label htmlFor="v-scope-id">
                {t('variables.scopeTargetUuid', { scope: formScope })}
              </Label>
              <Input
                id="v-scope-id"
                required
                value={formScopeId}
                onChange={(e) => setFormScopeId(e.target.value)}
                className="font-mono"
              />
            </div>
          ) : null}

          <div className="space-y-1">
            <Label htmlFor="v-key">{t('variables.col.key')}</Label>
            <Input
              id="v-key"
              required
              value={formKey}
              onChange={(e) => setFormKey(e.target.value)}
              placeholder="API_ENDPOINT_URL"
              className="font-mono"
            />
          </div>

          <div className="space-y-1">
            <Label htmlFor="v-val">{t('variables.col.value')}</Label>
            <Textarea
              id="v-val"
              required
              value={formValue}
              onChange={(e) => setFormValue(e.target.value)}
              className="font-mono text-xs"
            />
          </div>

          <div className="space-y-1">
            <Label htmlFor="v-ent">
              {t('variables.col.entitlement')} ({t('common.optional')})
            </Label>
            <Input
              id="v-ent"
              value={formEnt}
              onChange={(e) => setFormEnt(e.target.value)}
              className="font-mono"
            />
          </div>

          <div className="flex items-center justify-between rounded-md border border-border bg-card px-3 py-2">
            <Label htmlFor="v-secret">{t('variables.encryptAtRest')}</Label>
            <Switch
              id="v-secret"
              aria-label={t('variables.encryptAtRest')}
              checked={formIsSecret}
              onCheckedChange={setFormIsSecret}
            />
          </div>
        </form>
      </Modal>

      {/* Edit Variable Modal (PATCH /api/v1/admin/variables/:id) */}
      <Modal
        open={Boolean(editTarget)}
        onOpenChange={(open) => {
          if (!open) setEditTarget(null);
        }}
        title={t('variables.edit', { key: editTarget?.varKey ?? '' })}
        footer={
          <>
            <Button variant="outline" onClick={() => setEditTarget(null)}>
              {t('common.cancel')}
            </Button>
            <Button
              type="submit"
              form="edit-var-form"
              loading={saving}
              disabled={!editValidation || !editValidation.ok}
            >
              {t('common.save')}
            </Button>
          </>
        }
      >
        <form id="edit-var-form" onSubmit={(e) => void handleSaveEdit(e)} className="space-y-3">
          <div className="space-y-1">
            <Label htmlFor="ev-val">{t('variables.col.value')}</Label>
            <Textarea
              id="ev-val"
              value={editValue}
              onChange={(e) => setEditValue(e.target.value)}
              placeholder={
                editTarget?.isSecret ? t('variables.keepSecretPlaceholder') : undefined
              }
              className="font-mono text-xs"
            />
          </div>

          <div className="space-y-1">
            <Label htmlFor="ev-ent">
              {t('variables.col.entitlement')} ({t('common.optional')})
            </Label>
            <Input
              id="ev-ent"
              value={editEnt}
              onChange={(e) => setEditEnt(e.target.value)}
              className="font-mono"
            />
          </div>

          <div className="flex items-center justify-between rounded-md border border-border bg-card px-3 py-2">
            <Label htmlFor="ev-secret">{t('variables.encryptAtRest')}</Label>
            <Switch
              id="ev-secret"
              aria-label={t('variables.encryptAtRest')}
              checked={editIsSecret}
              onCheckedChange={setEditIsSecret}
            />
          </div>

          {editValidation && !editValidation.ok && editValidation.errorKey === 'secretDowngradeRequiresValue' ? (
            <div
              role="alert"
              className="rounded-md border border-status-danger-border bg-status-danger-bg px-3 py-2 text-xs text-status-danger-fg"
            >
              {t('variables.secretDowngradeError')}
            </div>
          ) : null}

          {editValidation && !editValidation.ok && editValidation.errorKey === 'noChanges' ? (
            <p className="text-[11px] text-muted-foreground">{t('common.noChanges')}</p>
          ) : null}
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title={`${t('common.delete')} — ${deleteTarget?.varKey ?? ''}`}
        description={t('variables.deleteDesc')}
        confirmLabel={t('common.delete')}
        cancelLabel={t('common.cancel')}
        loading={saving}
        onConfirm={() => void handleDelete()}
      />
    </div>
  );
}
