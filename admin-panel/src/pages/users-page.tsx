import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import { toast } from 'sonner';
import {
  Ban,
  Edit3,
  KeyRound,
  LogOut,
  Plus,
  Search,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { apiRequest, ApiError } from '@/lib/api';
import { useAuth } from '@/contexts/auth-context';
import { useI18n } from '@/i18n';
import { rbac } from '@/lib/rbac';
import { evaluatePasswordStrength, formatDateTime, formatNumber } from '@/lib/format';
import { PageHeader } from '@/components/layout/page-header';
import { SpotlightCard } from '@/components/21st/spotlight-card';
import { ShimmerButton } from '@/components/21st/shimmer-button';
import { Button } from '@/components/ui/button';
import { Input, Label, SelectNative } from '@/components/ui/input';
import { ConfirmDialog, Modal } from '@/components/ui/dialog';
import { StatusBadge } from '@/components/ui/status-badge';
import { mapDomainStatusToVariant, translateDomainStatus } from '@/components/ui/status-helpers';
import { DataTable, type ActiveFilterChip } from '@/components/ui/data-table';
import type {
  PaginationMeta,
  UserPublicDto,
  UserRole,
  UserStatsOverview,
  UserStatus,
} from '@/types/api';

const ALL_ROLES: UserRole[] = ['super_admin', 'admin', 'reseller', 'support', 'auditor', 'user'];

export function UsersPage() {
  const { user: currentUser } = useAuth();
  const { t, locale } = useI18n();
  const canManage = rbac.canManageUsers(currentUser?.role);
  const canKick = rbac.canKickUserSessions(currentUser?.role);
  const isSuper = rbac.isSuperAdmin(currentUser?.role);

  const [stats, setStats] = useState<UserStatsOverview | null>(null);
  const [users, setUsers] = useState<UserPublicDto[]>([]);
  const [meta, setMeta] = useState<PaginationMeta | undefined>();
  const [page, setPage] = useState(1);
  const [sortBy, setSortBy] = useState('createdAt');
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('desc');
  const [search, setSearch] = useState('');
  const [roleFilter, setRoleFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Modals
  const [createOpen, setCreateOpen] = useState(false);
  const [editUser, setEditUser] = useState<UserPublicDto | null>(null);
  const [banTarget, setBanTarget] = useState<UserPublicDto | null>(null);
  const [banReason, setBanReason] = useState('');
  const [resetTarget, setResetTarget] = useState<UserPublicDto | null>(null);
  const [resetPassword, setResetPassword] = useState('');
  const [deleteTarget, setDeleteTarget] = useState<UserPublicDto | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Create/edit form
  const [formUsername, setFormUsername] = useState('');
  const [formEmail, setFormEmail] = useState('');
  const [formPassword, setFormPassword] = useState('');
  const [formRole, setFormRole] = useState<UserRole>('user');
  const [formStatus, setFormStatus] = useState<UserStatus>('active');

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [statsRes, listRes] = await Promise.all([
        apiRequest<UserStatsOverview>('/api/v1/admin/users/stats/overview'),
        apiRequest<UserPublicDto[]>('/api/v1/admin/users', {
          query: {
            page,
            limit: 25,
            sort: sortBy,
            order: sortOrder,
            search: search.trim() || undefined,
            role: roleFilter || undefined,
            status: statusFilter || undefined,
          },
        }),
      ]);
      setStats(statsRes.data);
      setUsers(listRes.data);
      setMeta(listRes.meta);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('errors.network'));
    } finally {
      setLoading(false);
    }
  }, [page, sortBy, sortOrder, search, roleFilter, statusFilter, t]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const assignableRoles = isSuper ? ALL_ROLES : ALL_ROLES.filter((r) => r !== 'super_admin');
  const createPwChecks = evaluatePasswordStrength(formPassword);
  const resetPwChecks = evaluatePasswordStrength(resetPassword);

  const handleCreateUser = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      await apiRequest('/api/v1/admin/users', {
        method: 'POST',
        body: {
          username: formUsername.trim(),
          email: formEmail.trim(),
          password: formPassword,
          role: formRole,
          status: formStatus,
        },
      });
      toast.success('User created');
      setCreateOpen(false);
      setFormUsername('');
      setFormEmail('');
      setFormPassword('');
      void loadData();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleUpdateUser = async (e: FormEvent) => {
    e.preventDefault();
    if (!editUser) return;
    setSubmitting(true);
    try {
      const body: Record<string, unknown> = {
        username: formUsername.trim(),
        email: formEmail.trim(),
      };
      if (editUser.id !== currentUser?.id) {
        body.role = formRole;
        body.status = formStatus;
      }
      await apiRequest(`/api/v1/admin/users/${editUser.id}`, {
        method: 'PATCH',
        body,
      });
      toast.success('User updated');
      setEditUser(null);
      void loadData();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleBanToggle = async () => {
    if (!banTarget) return;
    setSubmitting(true);
    try {
      if (banTarget.status === 'banned') {
        await apiRequest(`/api/v1/admin/users/${banTarget.id}/unban`, { method: 'POST', body: {} });
        toast.success('User unbanned');
      } else {
        await apiRequest(`/api/v1/admin/users/${banTarget.id}/ban`, {
          method: 'POST',
          body: { reason: banReason.trim() || undefined },
        });
        toast.success('User banned and live sessions revoked');
      }
      setBanTarget(null);
      setBanReason('');
      void loadData();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleResetPassword = async (e: FormEvent) => {
    e.preventDefault();
    if (!resetTarget) return;
    setSubmitting(true);
    try {
      await apiRequest(`/api/v1/admin/users/${resetTarget.id}/reset-password`, {
        method: 'POST',
        body: { newPassword: resetPassword },
      });
      toast.success('Password reset and sessions revoked');
      setResetTarget(null);
      setResetPassword('');
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeleteUser = async () => {
    if (!deleteTarget) return;
    setSubmitting(true);
    try {
      await apiRequest(`/api/v1/admin/users/${deleteTarget.id}`, { method: 'DELETE' });
      toast.success('User deleted');
      setDeleteTarget(null);
      void loadData();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleKickSessions = useCallback(async (target: UserPublicDto) => {
    try {
      const res = await apiRequest<{ revokedAdminSessions: number; revokedLeases: number }>(
        `/api/v1/admin/users/${target.id}/kick-sessions`,
        { method: 'POST', body: { reason: 'Admin forced logout' } },
      );
      toast.success(
        `Kicked ${res.data.revokedAdminSessions} admin session(s) and ${res.data.revokedLeases} client lease(s)`,
      );
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    }
  }, [t]);

  const columns = useMemo<ColumnDef<UserPublicDto, unknown>[]>(
    () => [
      {
        id: 'username',
        header: t('users.col.username'),
        meta: { sortKey: 'username' },
        cell: ({ row }) => (
          <div className="min-w-0">
            <div className="font-medium text-foreground">{row.original.username}</div>
            <div className="text-[11px] text-muted-foreground">{row.original.email}</div>
          </div>
        ),
      },
      {
        id: 'role',
        header: t('users.col.role'),
        meta: { sortKey: 'role' },
        cell: ({ row }) => (
          <StatusBadge
            variant={
              row.original.role === 'super_admin'
                ? 'danger'
                : row.original.role === 'admin'
                  ? 'info'
                  : 'neutral'
            }
            label={row.original.role}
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
        id: 'totp',
        header: t('users.col.totp'),
        cell: ({ row }) => (
          <StatusBadge
            variant={row.original.totpEnabled ? 'success' : 'neutral'}
            icon={ShieldCheck}
            label={row.original.totpEnabled ? t('common.on') : t('common.off')}
          />
        ),
      },
      {
        id: 'lastLoginAt',
        header: t('users.col.lastLogin'),
        meta: { sortKey: 'lastLoginAt', align: 'right' },
        cell: ({ row }) => formatDateTime(row.original.lastLoginAt, locale),
      },
      {
        id: 'actions',
        header: t('common.actions'),
        enableHiding: false,
        cell: ({ row }) => {
          const target = row.original;
          const isSelf = target.id === currentUser?.id;
          const protectedSuper = target.role === 'super_admin' && !isSuper;
          const canEditTarget = canManage && !protectedSuper;
          const canKickTarget =
            canKick &&
            !protectedSuper &&
            (currentUser?.role !== 'support' || target.role === 'user');

          return (
            <div className="flex flex-wrap items-center gap-1">
              {canEditTarget ? (
                <Button
                  size="sm"
                  variant="outline"
                  aria-label={`${t('common.edit')} ${target.username}`}
                  title={t('common.edit')}
                  onClick={() => {
                    setEditUser(target);
                    setFormUsername(target.username);
                    setFormEmail(target.email);
                    setFormRole(target.role);
                    setFormStatus(target.status);
                  }}
                >
                  <Edit3 className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
              ) : null}
              {canEditTarget && !isSelf ? (
                <>
                  <Button
                    size="sm"
                    variant="outline"
                    aria-label={`${t('users.action.resetPassword')} ${target.username}`}
                    title={t('users.action.resetPassword')}
                    onClick={() => {
                      setResetTarget(target);
                      setResetPassword('');
                    }}
                  >
                    <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                  </Button>
                  <Button
                    size="sm"
                    variant={target.status === 'banned' ? 'secondary' : 'destructive'}
                    aria-label={`${target.status === 'banned' ? t('users.action.unban') : t('users.action.ban')} ${target.username}`}
                    title={
                      target.status === 'banned' ? t('users.action.unban') : t('users.action.ban')
                    }
                    onClick={() => {
                      setBanTarget(target);
                      setBanReason('');
                    }}
                  >
                    <Ban className="h-3.5 w-3.5" aria-hidden="true" />
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    aria-label={`${t('common.delete')} ${target.username}`}
                    title={t('common.delete')}
                    onClick={() => setDeleteTarget(target)}
                  >
                    <Trash2 className="h-3.5 w-3.5 text-status-danger-fg" aria-hidden="true" />
                  </Button>
                </>
              ) : null}
              {canKickTarget ? (
                <Button
                  size="sm"
                  variant="outline"
                  aria-label={`${t('users.action.kickSessions')} ${target.username}`}
                  title={t('users.action.kickSessions')}
                  onClick={() => void handleKickSessions(target)}
                >
                  <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
              ) : null}
            </div>
          );
        },
      },
    ],
    [t, locale, currentUser, isSuper, canManage, canKick, handleKickSessions],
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
  if (roleFilter) {
    chips.push({
      key: 'role',
      label: `${t('users.col.role')}: ${roleFilter}`,
      onRemove: () => {
        setRoleFilter('');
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

  return (
    <div className="min-w-0 space-y-5">
      <PageHeader
        title={t('users.title')}
        subtitle={t('users.subtitle')}
        actions={
          canManage ? (
            <ShimmerButton
              size="sm"
              onClick={() => {
                setFormUsername('');
                setFormEmail('');
                setFormPassword('');
                setFormRole('user');
                setFormStatus('active');
                setCreateOpen(true);
              }}
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t('users.create')}</span>
            </ShimmerButton>
          ) : null
        }
      />

      {/* Stats Strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <SpotlightCard className="p-3.5">
          <div className="text-xs text-muted-foreground">{t('users.stats.total')}</div>
          <div className="mt-1 font-mono text-xl font-semibold tabular-nums">
            {stats ? formatNumber(stats.totalUsers, locale) : '—'}
          </div>
        </SpotlightCard>
        <SpotlightCard className="p-3.5">
          <div className="text-xs text-muted-foreground">{t('users.stats.active')}</div>
          <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-status-success-fg">
            {stats ? formatNumber(stats.activeUsers, locale) : '—'}
          </div>
        </SpotlightCard>
        <SpotlightCard className="p-3.5">
          <div className="text-xs text-muted-foreground">{t('users.stats.banned')}</div>
          <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-status-danger-fg">
            {stats ? formatNumber(stats.bannedUsers, locale) : '—'}
          </div>
        </SpotlightCard>
        <SpotlightCard className="p-3.5">
          <div className="text-xs text-muted-foreground">{t('users.stats.totp')}</div>
          <div className="mt-1 font-mono text-xl font-semibold tabular-nums">
            {stats ? formatNumber(stats.totpEnabledUsers, locale) : '—'}
          </div>
        </SpotlightCard>
      </div>

      {/* Filters */}
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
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
            placeholder={t('users.searchPlaceholder')}
            className="pl-8"
          />
        </div>
        <SelectNative
          aria-label={t('users.col.role')}
          value={roleFilter}
          onChange={(e) => {
            setRoleFilter(e.target.value);
            setPage(1);
          }}
        >
          <option value="">{t('common.all')} — {t('users.col.role')}</option>
          {ALL_ROLES.map((r) => (
            <option key={r} value={r}>
              {r}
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
          <option value="active">{t('status.active')}</option>
          <option value="suspended">{t('status.suspended')}</option>
          <option value="banned">{t('status.banned')}</option>
        </SelectNative>
      </div>

      <DataTable
        data={users}
        columns={columns}
        meta={meta}
        loading={loading}
        error={error}
        onRetry={() => void loadData()}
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
          setRoleFilter('');
          setStatusFilter('');
          setPage(1);
        }}
      />

      {/* Create User Modal */}
      <Modal
        open={createOpen}
        onOpenChange={setCreateOpen}
        title={t('users.create')}
        footer={
          <>
            <Button variant="outline" onClick={() => setCreateOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              type="submit"
              form="create-user-form"
              loading={submitting}
              disabled={!createPwChecks.valid}
            >
              {t('common.create')}
            </Button>
          </>
        }
      >
        <form id="create-user-form" onSubmit={(e) => void handleCreateUser(e)} className="space-y-3">
          <div className="space-y-1">
            <Label htmlFor="u-create-name">{t('users.col.username')}</Label>
            <Input
              id="u-create-name"
              required
              minLength={3}
              value={formUsername}
              onChange={(e) => setFormUsername(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="u-create-email">{t('users.col.email')}</Label>
            <Input
              id="u-create-email"
              type="email"
              required
              value={formEmail}
              onChange={(e) => setFormEmail(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="u-create-pass">{t('auth.password')}</Label>
            <Input
              id="u-create-pass"
              type="password"
              required
              value={formPassword}
              onChange={(e) => setFormPassword(e.target.value)}
            />
            <div className="flex flex-wrap gap-1.5 pt-1 text-[11px]">
              <span className={createPwChecks.length ? 'text-status-success-fg' : 'text-subtle-foreground'}>
                {t('settings.password.ruleLengthShort')}
              </span>
              <span className={createPwChecks.upper ? 'text-status-success-fg' : 'text-subtle-foreground'}>
                A-Z
              </span>
              <span className={createPwChecks.lower ? 'text-status-success-fg' : 'text-subtle-foreground'}>
                a-z
              </span>
              <span className={createPwChecks.digit ? 'text-status-success-fg' : 'text-subtle-foreground'}>
                0-9
              </span>
              <span className={createPwChecks.symbol ? 'text-status-success-fg' : 'text-subtle-foreground'}>
                {t('settings.password.ruleSymbol')}
              </span>
            </div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <Label htmlFor="u-create-role">{t('users.col.role')}</Label>
              <SelectNative
                id="u-create-role"
                value={formRole}
                onChange={(e) => setFormRole(e.target.value as UserRole)}
              >
                {assignableRoles.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </SelectNative>
            </div>
            <div className="space-y-1">
              <Label htmlFor="u-create-status">{t('common.status')}</Label>
              <SelectNative
                id="u-create-status"
                value={formStatus}
                onChange={(e) => setFormStatus(e.target.value as UserStatus)}
              >
                <option value="active">{t('status.active')}</option>
                <option value="suspended">{t('status.suspended')}</option>
              </SelectNative>
            </div>
          </div>
        </form>
      </Modal>

      {/* Edit User Modal */}
      <Modal
        open={Boolean(editUser)}
        onOpenChange={(open) => {
          if (!open) setEditUser(null);
        }}
        title={`${t('common.edit')} — ${editUser?.username ?? ''}`}
        footer={
          <>
            <Button variant="outline" onClick={() => setEditUser(null)}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" form="edit-user-form" loading={submitting}>
              {t('common.save')}
            </Button>
          </>
        }
      >
        <form id="edit-user-form" onSubmit={(e) => void handleUpdateUser(e)} className="space-y-3">
          <div className="space-y-1">
            <Label htmlFor="u-edit-name">{t('users.col.username')}</Label>
            <Input
              id="u-edit-name"
              required
              value={formUsername}
              onChange={(e) => setFormUsername(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="u-edit-email">{t('users.col.email')}</Label>
            <Input
              id="u-edit-email"
              type="email"
              required
              value={formEmail}
              onChange={(e) => setFormEmail(e.target.value)}
            />
          </div>
          {editUser && editUser.id !== currentUser?.id ? (
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label htmlFor="u-edit-role">{t('users.col.role')}</Label>
                <SelectNative
                  id="u-edit-role"
                  value={formRole}
                  onChange={(e) => setFormRole(e.target.value as UserRole)}
                >
                  {assignableRoles.map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </SelectNative>
              </div>
              <div className="space-y-1">
                <Label htmlFor="u-edit-status">{t('common.status')}</Label>
                <SelectNative
                  id="u-edit-status"
                  value={formStatus}
                  onChange={(e) => setFormStatus(e.target.value as UserStatus)}
                >
                  <option value="active">{t('status.active')}</option>
                  <option value="suspended">{t('status.suspended')}</option>
                  <option value="banned">{t('status.banned')}</option>
                </SelectNative>
              </div>
            </div>
          ) : null}
        </form>
      </Modal>

      {/* Ban / Unban Confirm */}
      <ConfirmDialog
        open={Boolean(banTarget)}
        onOpenChange={(open) => {
          if (!open) setBanTarget(null);
        }}
        title={
          banTarget?.status === 'banned'
            ? `${t('users.action.unban')} — ${banTarget.username}`
            : `${t('users.action.ban')} — ${banTarget?.username ?? ''}`
        }
        description={
          banTarget?.status === 'banned'
            ? t('users.unbanConfirmDesc')
            : t('users.banConfirmDesc')
        }
        confirmLabel={
          banTarget?.status === 'banned' ? t('users.action.unban') : t('users.action.ban')
        }
        cancelLabel={t('common.cancel')}
        destructive={banTarget?.status !== 'banned'}
        loading={submitting}
        onConfirm={() => void handleBanToggle()}
      >
        {banTarget?.status !== 'banned' ? (
          <div className="space-y-1">
            <Label htmlFor="ban-reason">{t('common.reason')}</Label>
            <Input
              id="ban-reason"
              value={banReason}
              onChange={(e) => setBanReason(e.target.value)}
              placeholder={t('users.banReasonPlaceholder')}
            />
          </div>
        ) : null}
      </ConfirmDialog>

      {/* Reset Password Modal */}
      <Modal
        open={Boolean(resetTarget)}
        onOpenChange={(open) => {
          if (!open) setResetTarget(null);
        }}
        title={`${t('users.action.resetPassword')} — ${resetTarget?.username ?? ''}`}
        footer={
          <>
            <Button variant="outline" onClick={() => setResetTarget(null)}>
              {t('common.cancel')}
            </Button>
            <Button
              type="submit"
              form="reset-user-pw-form"
              loading={submitting}
              disabled={!resetPwChecks.valid}
            >
              {t('users.action.resetPassword')}
            </Button>
          </>
        }
      >
        <form
          id="reset-user-pw-form"
          onSubmit={(e) => void handleResetPassword(e)}
          className="space-y-3"
        >
          <div className="space-y-1">
            <Label htmlFor="u-reset-pw">{t('settings.password.new')}</Label>
            <Input
              id="u-reset-pw"
              type="password"
              required
              value={resetPassword}
              onChange={(e) => setResetPassword(e.target.value)}
            />
            <div className="flex flex-wrap gap-1.5 pt-1 text-[11px]">
              <span className={resetPwChecks.length ? 'text-status-success-fg' : 'text-subtle-foreground'}>
                {t('settings.password.ruleLengthShort')}
              </span>
              <span className={resetPwChecks.upper ? 'text-status-success-fg' : 'text-subtle-foreground'}>
                A-Z
              </span>
              <span className={resetPwChecks.lower ? 'text-status-success-fg' : 'text-subtle-foreground'}>
                a-z
              </span>
              <span className={resetPwChecks.digit ? 'text-status-success-fg' : 'text-subtle-foreground'}>
                0-9
              </span>
              <span className={resetPwChecks.symbol ? 'text-status-success-fg' : 'text-subtle-foreground'}>
                {t('settings.password.ruleSymbol')}
              </span>
            </div>
          </div>
        </form>
      </Modal>

      {/* Delete User Confirm */}
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title={`${t('common.delete')} — ${deleteTarget?.username ?? ''}`}
        description={t('users.deleteConfirmDesc')}
        confirmLabel={t('common.delete')}
        cancelLabel={t('common.cancel')}
        loading={submitting}
        onConfirm={() => void handleDeleteUser()}
      />
    </div>
  );
}
