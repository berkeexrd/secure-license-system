import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import { toast } from 'sonner';
import { Edit3, FileDown, Search, Trash2, UploadCloud } from 'lucide-react';
import { apiRequest, ApiError } from '@/lib/api';
import { useAuth } from '@/contexts/auth-context';
import { useI18n } from '@/i18n';
import { rbac } from '@/lib/rbac';
import { formatBytes, formatDateTime, formatNumber, truncateMiddle } from '@/lib/format';
import { PageHeader } from '@/components/layout/page-header';
import { SpotlightCard } from '@/components/21st/spotlight-card';
import { ShimmerButton } from '@/components/21st/shimmer-button';
import { Button } from '@/components/ui/button';
import { Input, Label, SelectNative } from '@/components/ui/input';
import { ConfirmDialog, Modal } from '@/components/ui/dialog';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { StatusBadge } from '@/components/ui/status-badge';
import { mapDomainStatusToVariant, translateDomainStatus } from '@/components/ui/status-helpers';
import { CopyButton } from '@/components/ui/copy-button';
import { DataTable, type ActiveFilterChip } from '@/components/ui/data-table';
import type {
  DownloadLogDto,
  FilePublicDto,
  FileStatsOverview,
  PaginationMeta,
  ProductRecord,
  UserRole,
} from '@/types/api';

const ALL_ROLES: UserRole[] = ['user', 'reseller', 'support', 'auditor', 'admin', 'super_admin'];

export function FilesPage() {
  const { user } = useAuth();
  const { t, locale } = useI18n();
  const canManage = rbac.canManageFiles(user?.role);

  const [stats, setStats] = useState<FileStatsOverview | null>(null);
  const [products, setProducts] = useState<ProductRecord[]>([]);
  const [files, setFiles] = useState<FilePublicDto[]>([]);
  const [meta, setMeta] = useState<PaginationMeta | undefined>();
  const [page, setPage] = useState(1);
  const [sortBy, setSortBy] = useState('createdAt');
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('desc');
  const [search, setSearch] = useState('');
  const [productFilter, setProductFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Upload modal state (strictly isolated from Edit modal state)
  const [uploadOpen, setUploadOpen] = useState(false);
  const [upFile, setUpFile] = useState<File | null>(null);
  const [upProductId, setUpProductId] = useState('');
  const [upFileId, setUpFileId] = useState('');
  const [upVersion, setUpVersion] = useState('1.0.0');
  const [upDesc, setUpDesc] = useState('');
  const [upEnt, setUpEnt] = useState('');
  const [upRoles, setUpRoles] = useState<UserRole[]>([]);
  const [uploading, setUploading] = useState(false);

  // Dedicated Edit Metadata modal state
  const [editTarget, setEditTarget] = useState<FilePublicDto | null>(null);
  const [editFilename, setEditFilename] = useState('');
  const [editVersion, setEditVersion] = useState('');
  const [editDesc, setEditDesc] = useState('');
  const [editEnt, setEditEnt] = useState('');
  const [editRoles, setEditRoles] = useState<UserRole[]>([]);

  // Delete state
  const [deleteTarget, setDeleteTarget] = useState<FilePublicDto | null>(null);
  const [saving, setSaving] = useState(false);

  // Downloads drawer
  const [logsFile, setLogsFile] = useState<FilePublicDto | null>(null);
  const [downloadLogs, setDownloadLogs] = useState<DownloadLogDto[]>([]);
  const [loadingLogs, setLoadingLogs] = useState(false);

  useEffect(() => {
    void apiRequest<ProductRecord[]>('/api/v1/admin/products', { query: { page: 1, limit: 200 } })
      .then((res) => {
        setProducts(res.data);
        if (res.data[0]) setUpProductId(res.data[0].id);
      })
      .catch(() => undefined);
  }, []);

  const loadFiles = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [stRes, listRes] = await Promise.all([
        apiRequest<FileStatsOverview>('/api/v1/admin/files/stats/overview'),
        apiRequest<FilePublicDto[]>('/api/v1/admin/files', {
          query: {
            page,
            limit: 25,
            sort: sortBy,
            order: sortOrder,
            search: search.trim() || undefined,
            productId: productFilter || undefined,
          },
        }),
      ]);
      setStats(stRes.data);
      setFiles(listRes.data);
      setMeta(listRes.meta);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('errors.network'));
    } finally {
      setLoading(false);
    }
  }, [page, sortBy, sortOrder, search, productFilter, t]);

  useEffect(() => {
    void loadFiles();
  }, [loadFiles]);

  const openUploadModal = () => {
    setUpFile(null);
    setUpFileId('');
    setUpVersion('1.0.0');
    setUpDesc('');
    setUpEnt('');
    setUpRoles([]);
    if (!upProductId && products[0]) {
      setUpProductId(products[0].id);
    }
    setUploadOpen(true);
  };

  const openEditModal = useCallback((file: FilePublicDto) => {
    setEditTarget(file);
    setEditFilename(file.filename);
    setEditVersion(file.version ?? '');
    setEditDesc(file.description ?? '');
    setEditEnt(file.requiredEntitlement ?? '');
    setEditRoles([...file.allowedRoles]);
  }, []);

  const handleUpload = async (e: FormEvent) => {
    e.preventDefault();
    if (!upFile || !upProductId || !upFileId.trim()) return;
    setUploading(true);
    try {
      const fd = new FormData();
      fd.append('productId', upProductId);
      fd.append('fileid', upFileId.trim());
      if (upVersion.trim()) fd.append('version', upVersion.trim());
      if (upDesc.trim()) fd.append('description', upDesc.trim());
      if (upEnt.trim()) fd.append('requiredEntitlement', upEnt.trim());
      if (upRoles.length > 0) fd.append('allowedRoles', JSON.stringify(upRoles));
      fd.append('file', upFile);

      await apiRequest<FilePublicDto>('/api/v1/admin/files/upload', {
        method: 'POST',
        body: fd,
      });
      toast.success('Artifact encrypted with AES-256-GCM and stored in vault');
      setUploadOpen(false);
      setUpFile(null);
      setUpFileId('');
      setUpVersion('1.0.0');
      setUpDesc('');
      setUpEnt('');
      setUpRoles([]);
      void loadFiles();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setUploading(false);
    }
  };

  const handleSaveEdit = async (e: FormEvent) => {
    e.preventDefault();
    if (!editTarget || !editFilename.trim()) return;
    setSaving(true);
    try {
      await apiRequest(`/api/v1/admin/files/${editTarget.id}`, {
        method: 'PATCH',
        body: {
          filename: editFilename.trim(),
          version: editVersion.trim() || null,
          description: editDesc.trim() || null,
          requiredEntitlement: editEnt.trim() || null,
          allowedRoles: editRoles,
        },
      });
      toast.success('File metadata updated');
      setEditTarget(null);
      void loadFiles();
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
      await apiRequest(`/api/v1/admin/files/${deleteTarget.id}`, { method: 'DELETE' });
      toast.success('Artifact soft-deleted');
      setDeleteTarget(null);
      void loadFiles();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setSaving(false);
    }
  };

  const openLogs = useCallback(
    async (file: FilePublicDto) => {
      setLogsFile(file);
      setLoadingLogs(true);
      try {
        const res = await apiRequest<DownloadLogDto[]>(`/api/v1/admin/files/${file.id}/downloads`, {
          query: { page: 1, limit: 50, sort: 'startedAt', order: 'desc' },
        });
        setDownloadLogs(res.data);
      } catch (err) {
        toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
      } finally {
        setLoadingLogs(false);
      }
    },
    [t],
  );

  const toggleUploadRole = (role: UserRole) => {
    setUpRoles((prev) =>
      prev.includes(role) ? prev.filter((r) => r !== role) : [...prev, role],
    );
  };

  const toggleEditRole = (role: UserRole) => {
    setEditRoles((prev) =>
      prev.includes(role) ? prev.filter((r) => r !== role) : [...prev, role],
    );
  };

  const columns = useMemo<ColumnDef<FilePublicDto, unknown>[]>(
    () => [
      {
        id: 'fileid',
        header: t('files.col.fileid'),
        meta: { sortKey: 'fileid' },
        cell: ({ row }) => (
          <div>
            <div className="font-mono text-xs font-medium text-foreground">
              {row.original.fileid}
            </div>
            <div className="text-[11px] text-muted-foreground">{row.original.filename}</div>
          </div>
        ),
      },
      {
        id: 'version',
        header: t('files.col.version'),
        meta: { sortKey: 'version' },
        cell: ({ row }) => (
          <span className="font-mono text-xs text-muted-foreground">
            {row.original.version ?? '—'}
          </span>
        ),
      },
      {
        id: 'sha256',
        header: t('files.col.sha256'),
        cell: ({ row }) => (
          <div className="flex items-center gap-1.5 font-mono text-xs text-muted-foreground">
            <span>{truncateMiddle(row.original.sha256Hash, 8, 6)}</span>
            <CopyButton value={row.original.sha256Hash} />
          </div>
        ),
      },
      {
        id: 'fileSize',
        header: t('files.col.size'),
        meta: { sortKey: 'fileSize', align: 'right' },
        cell: ({ row }) => formatBytes(row.original.fileSize),
      },
      {
        id: 'downloadCount',
        header: t('files.col.downloads'),
        meta: { sortKey: 'downloadCount', align: 'right' },
        cell: ({ row }) => formatNumber(row.original.downloadCount, locale),
      },
      {
        id: 'actions',
        header: t('common.actions'),
        enableHiding: false,
        cell: ({ row }) => (
          <div className="flex items-center gap-1">
            <Button size="sm" variant="outline" onClick={() => void openLogs(row.original)}>
              <FileDown className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t('files.action.logs')}</span>
            </Button>
            {canManage ? (
              <>
                <Button
                  size="sm"
                  variant="outline"
                  aria-label={`${t('common.edit')} ${row.original.fileid}`}
                  title={t('common.edit')}
                  onClick={() => openEditModal(row.original)}
                >
                  <Edit3 className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  aria-label={`${t('common.delete')} ${row.original.fileid}`}
                  title={t('common.delete')}
                  onClick={() => setDeleteTarget(row.original)}
                >
                  <Trash2 className="h-3.5 w-3.5 text-status-danger-fg" aria-hidden="true" />
                </Button>
              </>
            ) : null}
          </div>
        ),
      },
    ],
    [t, locale, canManage, openLogs, openEditModal],
  );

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

  return (
    <div className="min-w-0 space-y-5">
      <PageHeader
        title={t('files.title')}
        subtitle={t('files.subtitle')}
        actions={
          canManage ? (
            <ShimmerButton size="sm" onClick={openUploadModal}>
              <UploadCloud className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t('files.upload')}</span>
            </ShimmerButton>
          ) : null
        }
      />

      {/* Vault Stats */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <SpotlightCard className="p-3.5">
          <div className="text-xs text-muted-foreground">{t('files.stats.active')}</div>
          <div className="mt-1 font-mono text-xl font-semibold tabular-nums">
            {stats ? formatNumber(stats.totalActiveFiles, locale) : '—'}
          </div>
        </SpotlightCard>
        <SpotlightCard className="p-3.5">
          <div className="text-xs text-muted-foreground">{t('files.stats.storage')}</div>
          <div className="mt-1 font-mono text-xl font-semibold tabular-nums">
            {stats ? formatBytes(stats.totalStorageBytes) : '—'}
          </div>
        </SpotlightCard>
        <SpotlightCard className="p-3.5">
          <div className="text-xs text-muted-foreground">{t('files.stats.totalDownloads')}</div>
          <div className="mt-1 font-mono text-xl font-semibold tabular-nums">
            {stats ? formatNumber(stats.totalDownloads, locale) : '—'}
          </div>
        </SpotlightCard>
        <SpotlightCard className="p-3.5">
          <div className="text-xs text-muted-foreground">{t('files.stats.completed')}</div>
          <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-status-success-fg">
            {stats ? formatNumber(stats.completedDownloads, locale) : '—'}
          </div>
        </SpotlightCard>
      </div>

      {/* Filters */}
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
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
            placeholder={t('files.searchPlaceholder')}
            className="pl-8"
          />
        </div>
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
      </div>

      <DataTable
        data={files}
        columns={columns}
        meta={meta}
        loading={loading}
        error={error}
        onRetry={() => void loadFiles()}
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
          setSearch('');
          setProductFilter('');
          setPage(1);
        }}
      />

      {/* Upload Multipart Modal */}
      <Modal
        open={uploadOpen}
        onOpenChange={setUploadOpen}
        title={t('files.upload')}
        footer={
          <>
            <Button variant="outline" onClick={() => setUploadOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              type="submit"
              form="upload-file-form"
              loading={uploading}
              disabled={!upFile || !upProductId || !upFileId.trim()}
            >
              {t('files.upload')}
            </Button>
          </>
        }
      >
        <form id="upload-file-form" onSubmit={(e) => void handleUpload(e)} className="space-y-3">
          <div className="space-y-1">
            <Label htmlFor="up-prod">{t('common.product')}</Label>
            <SelectNative
              id="up-prod"
              required
              value={upProductId}
              onChange={(e) => setUpProductId(e.target.value)}
            >
              {products.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </SelectNative>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="up-fileid">{t('files.col.fileid')}</Label>
              <Input
                id="up-fileid"
                required
                value={upFileId}
                onChange={(e) => setUpFileId(e.target.value)}
                placeholder="payload-v2"
                className="font-mono"
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="up-ver">{t('files.col.version')}</Label>
              <Input
                id="up-ver"
                value={upVersion}
                onChange={(e) => setUpVersion(e.target.value)}
                className="font-mono"
              />
            </div>
          </div>
          <div className="space-y-1">
            <Label htmlFor="up-ent">
              {t('files.col.entitlement')} ({t('common.optional')})
            </Label>
            <Input
              id="up-ent"
              value={upEnt}
              onChange={(e) => setUpEnt(e.target.value)}
              placeholder="pro.downloads"
              className="font-mono"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="up-desc">{t('common.description')}</Label>
            <Input id="up-desc" value={upDesc} onChange={(e) => setUpDesc(e.target.value)} />
          </div>
          <div className="space-y-1">
            <Label>
              {t('files.allowedRoles')} ({t('common.optional')})
            </Label>
            <div className="flex flex-wrap gap-1.5">
              {ALL_ROLES.map((role) => (
                <button
                  key={role}
                  type="button"
                  aria-pressed={upRoles.includes(role)}
                  onClick={() => toggleUploadRole(role)}
                  className={`rounded border px-2 py-1 font-mono text-[11px] transition-colors ${
                    upRoles.includes(role)
                      ? 'border-primary bg-primary text-primary-foreground'
                      : 'border-border bg-card text-muted-foreground hover:text-foreground'
                  }`}
                >
                  {role}
                </button>
              ))}
            </div>
          </div>
          <div className="space-y-1">
            <Label htmlFor="up-blob">{t('files.binaryArtifact')}</Label>
            <label
              htmlFor="up-blob"
              className="flex cursor-pointer flex-col items-center justify-center gap-1.5 rounded-lg border border-dashed border-border-strong bg-background px-4 py-5 text-center text-xs text-muted-foreground hover:border-foreground"
            >
              <UploadCloud className="h-5 w-5" aria-hidden="true" />
              <span>
                {upFile ? `${upFile.name} (${formatBytes(upFile.size)})` : t('files.dropzone')}
              </span>
              <input
                id="up-blob"
                type="file"
                className="sr-only"
                onChange={(e) => setUpFile(e.target.files?.[0] ?? null)}
              />
            </label>
          </div>
        </form>
      </Modal>

      {/* Edit Metadata Modal (Isolated state + filename & allowedRoles controls) */}
      <Modal
        open={Boolean(editTarget)}
        onOpenChange={(open) => {
          if (!open) setEditTarget(null);
        }}
        title={t('files.editMetadata', { fileid: editTarget?.fileid ?? '' })}
        footer={
          <>
            <Button variant="outline" onClick={() => setEditTarget(null)}>
              {t('common.cancel')}
            </Button>
            <Button
              type="submit"
              form="edit-file-form"
              loading={saving}
              disabled={!editFilename.trim()}
            >
              {t('common.save')}
            </Button>
          </>
        }
      >
        <form id="edit-file-form" onSubmit={(e) => void handleSaveEdit(e)} className="space-y-3">
          <div className="space-y-1">
            <Label htmlFor="ef-filename">{t('files.col.filename')}</Label>
            <Input
              id="ef-filename"
              required
              value={editFilename}
              onChange={(e) => setEditFilename(e.target.value)}
              className="font-mono"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="ef-ver">{t('files.col.version')}</Label>
            <Input
              id="ef-ver"
              value={editVersion}
              onChange={(e) => setEditVersion(e.target.value)}
              className="font-mono"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="ef-ent">{t('files.col.entitlement')}</Label>
            <Input
              id="ef-ent"
              value={editEnt}
              onChange={(e) => setEditEnt(e.target.value)}
              className="font-mono"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="ef-desc">{t('common.description')}</Label>
            <Input id="ef-desc" value={editDesc} onChange={(e) => setEditDesc(e.target.value)} />
          </div>
          <div className="space-y-1">
            <Label>
              {t('files.allowedRoles')} ({t('common.optional')})
            </Label>
            <div className="flex flex-wrap gap-1.5">
              {ALL_ROLES.map((role) => (
                <button
                  key={role}
                  type="button"
                  aria-pressed={editRoles.includes(role)}
                  onClick={() => toggleEditRole(role)}
                  className={`rounded border px-2 py-1 font-mono text-[11px] transition-colors ${
                    editRoles.includes(role)
                      ? 'border-primary bg-primary text-primary-foreground'
                      : 'border-border bg-card text-muted-foreground hover:text-foreground'
                  }`}
                >
                  {role}
                </button>
              ))}
            </div>
          </div>
        </form>
      </Modal>

      {/* Delete Confirm */}
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title={`${t('common.delete')} — ${deleteTarget?.fileid ?? ''}`}
        description={t('files.deleteDesc')}
        confirmLabel={t('common.delete')}
        cancelLabel={t('common.cancel')}
        loading={saving}
        onConfirm={() => void handleDelete()}
      />

      {/* Download Logs Drawer */}
      <SlideOverDrawer
        open={Boolean(logsFile)}
        onOpenChange={(open) => {
          if (!open) setLogsFile(null);
        }}
        title={t('files.drawer.downloads')}
        subtitle={logsFile ? `${logsFile.fileid} (${logsFile.filename})` : undefined}
      >
        {loadingLogs ? (
          <div className="py-10 text-center text-xs text-muted-foreground">{t('common.loading')}</div>
        ) : downloadLogs.length === 0 ? (
          <div className="rounded-lg border border-dashed border-border p-6 text-center text-xs text-muted-foreground">
            {t('common.noData')}
          </div>
        ) : (
          <div className="space-y-2">
            {downloadLogs.map((log) => (
              <div
                key={log.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-card px-3.5 py-2.5 text-xs"
              >
                <div>
                  <div className="font-mono text-foreground">{log.clientIp ?? '—'}</div>
                  <div className="font-mono text-[11px] tabular-nums text-muted-foreground">
                    {formatBytes(log.bytesSent)} / {formatBytes(log.fileSize)} ·{' '}
                    {formatDateTime(log.startedAt, locale)}
                  </div>
                </div>
                <StatusBadge
                  variant={mapDomainStatusToVariant(log.status)}
                  label={translateDomainStatus(log.status, t)}
                />
              </div>
            ))}
          </div>
        )}
      </SlideOverDrawer>
    </div>
  );
}
