import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { toast } from 'sonner';
import {
  Download,
  Info,
  KeyRound,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Trash2,
} from 'lucide-react';
import { apiDownloadBlob, apiRequest, ApiError, triggerBrowserDownload } from '@/lib/api';
import { useAuth } from '@/contexts/auth-context';
import { useI18n } from '@/i18n';
import { rbac } from '@/lib/rbac';
import { formatDateTime, truncateMiddle } from '@/lib/format';
import { resolveOfflineCertIncludeSecrets } from '@/lib/form-guards';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { ConfirmDialog } from '@/components/ui/dialog';
import { StatusBadge } from '@/components/ui/status-badge';
import { mapDomainStatusToVariant, translateDomainStatus } from '@/components/ui/status-helpers';
import { Button } from '@/components/ui/button';
import { Input, Label, SelectNative } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import { CopyButton } from '@/components/ui/copy-button';
import type {
  EntitlementRecord,
  LicenseDetail,
  LicenseHistoryRecord,
  MachineRecord,
  OfflineCertAlg,
  OfflineCertDomain,
  OfflineCertJsonResponse,
  PolicyRecord,
  SanitizedLicense,
} from '@/types/api';

export interface LicenseDrawerProps {
  licenseId: string | null;
  initialLicense?: SanitizedLicense | null;
  productName?: string | null;
  policies: PolicyRecord[];
  onClose: () => void;
  onChanged: () => void;
  onRotatedKey: (newKey: string) => void;
}

type ProtectedTriState = 'inherit' | 'true' | 'false';

function toProtectedTriState(val: boolean | null): ProtectedTriState {
  if (val === true) return 'true';
  if (val === false) return 'false';
  return 'inherit';
}

function fromProtectedTriState(val: ProtectedTriState): boolean | null {
  if (val === 'true') return true;
  if (val === 'false') return false;
  return null;
}

export function LicenseDrawer({
  licenseId,
  initialLicense = null,
  productName = null,
  policies,
  onClose,
  onChanged,
  onRotatedKey,
}: LicenseDrawerProps) {
  const { user } = useAuth();
  const { t, locale } = useI18n();

  const [detail, setDetail] = useState<LicenseDetail | null>(null);
  const [history, setHistory] = useState<LicenseHistoryRecord[]>([]);
  const [machines, setMachines] = useState<MachineRecord[]>([]);
  const [productEntitlements, setProductEntitlements] = useState<EntitlementRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const requestSeqRef = useRef(0);

  // License edit form state (PATCH /api/v1/admin/licenses/:id)
  const [editNote, setEditNote] = useState('');
  const [editMaxMachines, setEditMaxMachines] = useState('');
  const [editMaxUses, setEditMaxUses] = useState('');
  const [editProtected, setEditProtected] = useState<ProtectedTriState>('inherit');

  // Destructive confirmation dialog for Revoke / Ban
  const [confirmAction, setConfirmAction] = useState<'revoke' | 'ban' | null>(null);

  // Action inputs
  const [reason, setReason] = useState('');
  const [extendDays, setExtendDays] = useState('30');
  const [transferPolicyId, setTransferPolicyId] = useState('');
  const [transferUserId, setTransferUserId] = useState('');
  const [usageAmount, setUsageAmount] = useState('1');

  // Entitlement attach inputs (with optional expiresAt + maxUses)
  const [selectedEntId, setSelectedEntId] = useState('');
  const [entExpiresAt, setEntExpiresAt] = useState('');
  const [entMaxUses, setEntMaxUses] = useState('');

  // Offline cert inputs
  const [certDomain, setCertDomain] = useState<OfflineCertDomain>('license');
  const [certAlg, setCertAlg] = useState<OfflineCertAlg>('base64+ed25519');
  const [certLicenseKey, setCertLicenseKey] = useState('');
  const [certFingerprint, setCertFingerprint] = useState('');
  const [certTtlSeconds, setCertTtlSeconds] = useState('259200');
  const [certIncludeSecrets, setCertIncludeSecrets] = useState(false);
  const [certPreview, setCertPreview] = useState<OfflineCertJsonResponse | null>(null);

  const loadDetail = useCallback(
    async (id: string) => {
      const reqSeq = ++requestSeqRef.current;
      setLoading(true);
      try {
        const [licRes, histRes, machRes] = await Promise.all([
          apiRequest<LicenseDetail>(`/api/v1/admin/licenses/${id}`),
          apiRequest<LicenseHistoryRecord[]>(`/api/v1/admin/licenses/${id}/history`, {
            query: { page: 1, limit: 50, sort: 'createdAt', order: 'desc' },
          }),
          apiRequest<MachineRecord[]>('/api/v1/admin/machines', {
            query: { licenseId: id, page: 1, limit: 50, sort: 'activatedAt', order: 'desc' },
          }),
        ]);
        if (requestSeqRef.current !== reqSeq) return;

        setDetail(licRes.data);
        setHistory(histRes.data);
        setMachines(machRes.data);
        setTransferPolicyId(licRes.data.policyId);

        // Hydrate PATCH edit form
        setEditNote(licRes.data.note ?? '');
        setEditMaxMachines(licRes.data.maxMachinesOverride?.toString() ?? '');
        setEditMaxUses(licRes.data.maxUsesOverride?.toString() ?? '');
        setEditProtected(toProtectedTriState(licRes.data.protected));

        const entRes = await apiRequest<EntitlementRecord[]>(
          `/api/v1/admin/products/${licRes.data.productId}/entitlements`,
        );
        if (requestSeqRef.current !== reqSeq) return;

        setProductEntitlements(entRes.data);
        if (entRes.data[0]) {
          setSelectedEntId((prev) =>
            entRes.data.some((e) => e.id === prev) ? prev : (entRes.data[0]?.id ?? ''),
          );
        } else {
          setSelectedEntId('');
        }
      } catch (err) {
        if (requestSeqRef.current === reqSeq) {
          toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
        }
      } finally {
        if (requestSeqRef.current === reqSeq) {
          setLoading(false);
        }
      }
    },
    [t],
  );

  useEffect(() => {
    if (licenseId) {
      setDetail(null);
      setHistory([]);
      setMachines([]);
      setProductEntitlements([]);
      setCertPreview(null);
      setReason('');
      setConfirmAction(null);
      setEntExpiresAt('');
      setEntMaxUses('');
      void loadDetail(licenseId);
    } else {
      requestSeqRef.current += 1;
      setDetail(null);
      setHistory([]);
      setMachines([]);
      setProductEntitlements([]);
      setLoading(false);
    }
  }, [licenseId, loadDetail]);

  const activeDetail = detail && detail.id === licenseId ? detail : null;
  const summaryLicense: SanitizedLicense | null =
    activeDetail ?? (initialLicense && initialLicense.id === licenseId ? initialLicense : null);

  const runMutation = async (
    actionName: string,
    path: string,
    body: Record<string, unknown>,
    method: 'POST' | 'PATCH' | 'DELETE' = 'POST',
  ) => {
    if (!activeDetail) return;
    setBusyAction(actionName);
    try {
      const res = await apiRequest<Record<string, unknown>>(path, { method, body });
      toast.success(`${actionName} completed`);
      if (actionName === 'rotate' && typeof res.data.licenseKey === 'string') {
        onRotatedKey(res.data.licenseKey);
      }
      await loadDetail(activeDetail.id);
      onChanged();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setBusyAction(null);
    }
  };

  const handleSaveEdit = async (e: FormEvent) => {
    e.preventDefault();
    if (!activeDetail) return;
    const nextNote = editNote.trim() || null;
    const nextMaxMachines =
      editMaxMachines.trim() === '' ? null : Math.trunc(Number(editMaxMachines));
    const nextMaxUses = editMaxUses.trim() === '' ? null : Math.trunc(Number(editMaxUses));
    const nextProtected = fromProtectedTriState(editProtected);

    const body: Record<string, unknown> = {};
    if (nextNote !== (activeDetail.note ?? null)) body.note = nextNote;
    if (nextMaxMachines !== activeDetail.maxMachinesOverride) {
      body.maxMachinesOverride = nextMaxMachines;
    }
    if (nextMaxUses !== activeDetail.maxUsesOverride) {
      body.maxUsesOverride = nextMaxUses;
    }
    if (nextProtected !== activeDetail.protected) {
      body.protected = nextProtected;
    }

    if (Object.keys(body).length === 0) {
      toast.info(t('common.noChanges'));
      return;
    }

    // Never send userId/policyId here so resellers can cleanly edit allowed fields (M3-B13)
    await runMutation('update', `/api/v1/admin/licenses/${activeDetail.id}`, body, 'PATCH');
  };

  const handleConfirmDestructive = async () => {
    if (!activeDetail || !confirmAction) return;
    const action = confirmAction;
    setConfirmAction(null);
    await runMutation(action, `/api/v1/admin/licenses/${activeDetail.id}/${action}`, {
      reason: reason || undefined,
    });
  };

  const handleIssueOfflineCert = async (downloadPem: boolean) => {
    if (!activeDetail) return;
    setBusyAction('offline-cert');
    try {
      const payload: Record<string, unknown> = {
        domain: certDomain,
        alg: certAlg,
        ttlSeconds: certTtlSeconds.trim() === '' ? 259200 : Math.trunc(Number(certTtlSeconds)),
        includeSecrets: resolveOfflineCertIncludeSecrets(
          certAlg,
          certIncludeSecrets,
          user?.role,
        ),
        format: downloadPem ? 'pem' : 'json',
      };
      if (certLicenseKey.trim()) payload.licenseKey = certLicenseKey.trim();
      if (certFingerprint.trim()) payload.fingerprint = certFingerprint.trim();

      if (downloadPem) {
        const { blob, filename } = await apiDownloadBlob(
          `/api/v1/admin/licenses/${activeDetail.id}/offline-cert`,
          { method: 'POST', body: payload },
        );
        triggerBrowserDownload(blob, filename ?? `license-${activeDetail.id}.lic`);
        toast.success('Offline .lic certificate downloaded');
      } else {
        const res = await apiRequest<OfflineCertJsonResponse>(
          `/api/v1/admin/licenses/${activeDetail.id}/offline-cert`,
          { method: 'POST', body: payload },
        );
        setCertPreview(res.data);
        toast.success('Offline certificate preview generated');
      }
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setBusyAction(null);
    }
  };

  const canOp = rbac.canMutateLicenseOperational(user?.role);
  const canAdmin = rbac.canMutateLicenseAdmin(user?.role);
  const canEdit = rbac.canCreateLicenses(user?.role);
  const canOffline = rbac.canIssueOfflineCert(user?.role);
  const status = activeDetail?.status;
  const isRevoked = status === 'revoked';

  const productPolicies = activeDetail
    ? policies.filter((p) => p.productId === activeDetail.productId)
    : [];
  const licensePolicy = activeDetail
    ? policies.find((p) => p.id === activeDetail.policyId)
    : undefined;
  const offlineDisabledByPolicy = licensePolicy ? !licensePolicy.allowOffline : false;

  return (
    <>
      <SlideOverDrawer
        open={Boolean(licenseId)}
        onOpenChange={(open) => {
          if (!open) onClose();
        }}
        title={summaryLicense ? summaryLicense.keyMasked : t('licenses.drawer.title')}
        subtitle={summaryLicense?.id ?? licenseId ?? undefined}
        copyId={summaryLicense?.id ?? licenseId ?? undefined}
      >
        {!activeDetail ? (
          <div className="space-y-4">
            {summaryLicense ? (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-card p-3.5">
                <div className="space-y-1">
                  <div className="font-mono text-sm font-semibold text-foreground">
                    {summaryLicense.keyMasked}
                  </div>
                  <div className="font-mono text-[11px] text-muted-foreground">
                    {productName ? `${productName} · ` : ''}
                    {t('licenses.drawer.prefixLabel')}: {summaryLicense.keyPrefix} ·{' '}
                    {t('licenses.drawer.last4Label')}: {summaryLicense.keyLast4}
                  </div>
                </div>
                <StatusBadge
                  variant={mapDomainStatusToVariant(summaryLicense.status)}
                  label={translateDomainStatus(summaryLicense.status, t)}
                />
              </div>
            ) : null}
            {loading ? (
              <div className="py-8 text-center text-xs text-muted-foreground">
                {t('common.loading')}
              </div>
            ) : null}
          </div>
        ) : (
          <Tabs defaultValue="overview" className="min-w-0">
            <TabsList className="w-full">
              <TabsTrigger value="overview">{t('licenses.drawer.overview')}</TabsTrigger>
              <TabsTrigger value="entitlements">{t('licenses.drawer.entitlements')}</TabsTrigger>
              <TabsTrigger value="machines">{t('licenses.drawer.machines')}</TabsTrigger>
              <TabsTrigger value="history">{t('licenses.drawer.history')}</TabsTrigger>
              {canOffline ? (
                <TabsTrigger value="offline">{t('licenses.drawer.offlineCert')}</TabsTrigger>
              ) : null}
            </TabsList>

            {/* Details & Lifecycle */}
            <TabsContent value="overview" className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-card p-3.5">
                <div className="space-y-1">
                  <div className="font-mono text-sm font-semibold text-foreground">
                    {activeDetail.keyMasked}
                  </div>
                  <div className="font-mono text-[11px] text-muted-foreground">
                    {productName ? `${productName} · ` : ''}
                    {t('licenses.drawer.prefixLabel')}: {activeDetail.keyPrefix} ·{' '}
                    {t('licenses.drawer.last4Label')}: {activeDetail.keyLast4}
                  </div>
                </div>
                <StatusBadge
                  variant={mapDomainStatusToVariant(activeDetail.status)}
                  label={translateDomainStatus(activeDetail.status, t)}
                />
              </div>

              <dl className="grid grid-cols-2 gap-2.5 rounded-lg border border-border bg-card p-3.5 text-xs">
                <div>
                  <dt className="text-muted-foreground">{t('licenses.col.uses')}</dt>
                  <dd className="mt-0.5 font-mono tabular-nums text-foreground">
                    {activeDetail.uses}
                    {activeDetail.maxUsesOverride !== null ? ` / ${activeDetail.maxUsesOverride}` : ''}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">{t('licenses.drawer.hwidResets')}</dt>
                  <dd className="mt-0.5 font-mono tabular-nums text-foreground">
                    {activeDetail.hwidResetsUsed}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">{t('licenses.col.expires')}</dt>
                  <dd className="mt-0.5 font-mono tabular-nums text-foreground">
                    {activeDetail.expiresAt
                      ? formatDateTime(activeDetail.expiresAt, locale)
                      : t('common.perpetual')}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">{t('licenses.col.created')}</dt>
                  <dd className="mt-0.5 font-mono tabular-nums text-foreground">
                    {formatDateTime(activeDetail.createdAt, locale)}
                  </dd>
                </div>
                {activeDetail.note ? (
                  <div className="col-span-2 border-t border-border pt-2">
                    <dt className="text-muted-foreground">{t('licenses.form.note')}</dt>
                    <dd className="mt-0.5 text-foreground">{activeDetail.note}</dd>
                  </div>
                ) : null}
                {activeDetail.revokeReason ? (
                  <div className="col-span-2 border-t border-border pt-2">
                    <dt className="text-status-danger-fg">{t('licenses.drawer.revokeReason')}</dt>
                    <dd className="mt-0.5 text-foreground">{activeDetail.revokeReason}</dd>
                  </div>
                ) : null}
              </dl>

              {/* Edit License Settings (PATCH /api/v1/admin/licenses/:id) */}
              {canEdit && !isRevoked ? (
                <form
                  onSubmit={(e) => void handleSaveEdit(e)}
                  className="space-y-3 rounded-lg border border-border bg-card p-3.5"
                >
                  <div className="text-xs font-semibold text-foreground">
                    {t('licenses.form.editTitle')}
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="lic-edit-note">{t('licenses.form.note')}</Label>
                    <Input
                      id="lic-edit-note"
                      value={editNote}
                      onChange={(e) => setEditNote(e.target.value)}
                      placeholder={t('licenses.form.notePlaceholder')}
                    />
                  </div>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <div className="space-y-1">
                      <Label htmlFor="lic-edit-maxm">
                        {t('licenses.form.maxMachinesOverride')}
                      </Label>
                      <Input
                        id="lic-edit-maxm"
                        type="number"
                        min={1}
                        max={100000}
                        value={editMaxMachines}
                        onChange={(e) => setEditMaxMachines(e.target.value)}
                        placeholder={t('licenses.form.inheritDefault')}
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="lic-edit-maxu">{t('licenses.form.maxUsesOverride')}</Label>
                      <Input
                        id="lic-edit-maxu"
                        type="number"
                        min={1}
                        max={1000000000}
                        value={editMaxUses}
                        onChange={(e) => setEditMaxUses(e.target.value)}
                        placeholder={t('licenses.form.inheritDefault')}
                      />
                    </div>
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="lic-edit-protected">{t('licenses.form.protected')}</Label>
                    <SelectNative
                      id="lic-edit-protected"
                      value={editProtected}
                      onChange={(e) => setEditProtected(e.target.value as ProtectedTriState)}
                    >
                      <option value="inherit">{t('licenses.form.protectedInherit')}</option>
                      <option value="true">{t('common.yes')}</option>
                      <option value="false">{t('common.no')}</option>
                    </SelectNative>
                  </div>
                  <Button type="submit" size="sm" variant="secondary" loading={busyAction === 'update'}>
                    <Save className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t('common.save')}</span>
                  </Button>
                </form>
              ) : null}

              {/* Lifecycle Actions */}
              {canOp || canAdmin ? (
                <div className="space-y-3 rounded-lg border border-border bg-card p-3.5">
                  <div className="space-y-1.5">
                    <Label htmlFor="lic-action-reason">{t('common.reason')}</Label>
                    <Input
                      id="lic-action-reason"
                      value={reason}
                      onChange={(e) => setReason(e.target.value)}
                      placeholder={t('licenses.drawer.reasonPlaceholder')}
                    />
                  </div>

                  <div className="flex flex-wrap gap-2">
                    {canOp &&
                    (status === 'active' || status === 'inactive' || status === 'frozen') ? (
                      <Button
                        size="sm"
                        variant="outline"
                        loading={busyAction === 'suspend'}
                        onClick={() =>
                          void runMutation('suspend', `/api/v1/admin/licenses/${activeDetail.id}/suspend`, {
                            reason: reason || undefined,
                          })
                        }
                      >
                        {t('licenses.action.suspend')}
                      </Button>
                    ) : null}

                    {canOp && status === 'suspended' ? (
                      <Button
                        size="sm"
                        variant="outline"
                        loading={busyAction === 'reinstate'}
                        onClick={() =>
                          void runMutation(
                            'reinstate',
                            `/api/v1/admin/licenses/${activeDetail.id}/reinstate`,
                            { reason: reason || undefined },
                          )
                        }
                      >
                        {t('licenses.action.reinstate')}
                      </Button>
                    ) : null}

                    {canOp && (status === 'active' || status === 'inactive') ? (
                      <Button
                        size="sm"
                        variant="outline"
                        loading={busyAction === 'freeze'}
                        onClick={() =>
                          void runMutation('freeze', `/api/v1/admin/licenses/${activeDetail.id}/freeze`, {
                            reason: reason || undefined,
                          })
                        }
                      >
                        {t('licenses.action.freeze')}
                      </Button>
                    ) : null}

                    {canOp && status === 'frozen' ? (
                      <Button
                        size="sm"
                        variant="outline"
                        loading={busyAction === 'unfreeze'}
                        onClick={() =>
                          void runMutation(
                            'unfreeze',
                            `/api/v1/admin/licenses/${activeDetail.id}/unfreeze`,
                            { reason: reason || undefined },
                          )
                        }
                      >
                        {t('licenses.action.unfreeze')}
                      </Button>
                    ) : null}

                    {canOp && !isRevoked ? (
                      <Button
                        size="sm"
                        variant="outline"
                        loading={busyAction === 'reset-hwid'}
                        onClick={() => {
                          if (!reason.trim()) {
                            toast.error(t('licenses.drawer.reasonRequiredHwid'));
                            return;
                          }
                          void runMutation(
                            'reset-hwid',
                            `/api/v1/admin/licenses/${activeDetail.id}/reset-hwid`,
                            { reason: reason.trim(), resetQuota: false },
                          );
                        }}
                      >
                        <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>{t('licenses.action.resetHwid')}</span>
                      </Button>
                    ) : null}

                    {canAdmin && !isRevoked ? (
                      <Button
                        size="sm"
                        variant="outline"
                        loading={busyAction === 'rotate'}
                        onClick={() =>
                          void runMutation('rotate', `/api/v1/admin/licenses/${activeDetail.id}/rotate`, {
                            reason: reason || undefined,
                          })
                        }
                      >
                        <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>{t('licenses.action.rotate')}</span>
                      </Button>
                    ) : null}

                    {canAdmin && status !== 'banned' && !isRevoked ? (
                      <Button
                        size="sm"
                        variant="destructive"
                        loading={busyAction === 'ban'}
                        onClick={() => setConfirmAction('ban')}
                      >
                        {t('licenses.action.ban')}
                      </Button>
                    ) : null}

                    {canAdmin && status === 'banned' ? (
                      <Button
                        size="sm"
                        variant="outline"
                        loading={busyAction === 'unban'}
                        onClick={() =>
                          void runMutation('unban', `/api/v1/admin/licenses/${activeDetail.id}/unban`, {
                            reason: reason || undefined,
                          })
                        }
                      >
                        {t('licenses.action.unban')}
                      </Button>
                    ) : null}

                    {canAdmin && !isRevoked ? (
                      <Button
                        size="sm"
                        variant="destructive"
                        loading={busyAction === 'revoke'}
                        onClick={() => setConfirmAction('revoke')}
                      >
                        {t('licenses.action.revoke')}
                      </Button>
                    ) : null}
                  </div>

                  {/* Extend */}
                  {canEdit && !isRevoked ? (
                    <div className="flex flex-wrap items-end gap-2 border-t border-border pt-3">
                      <div className="w-28 space-y-1">
                        <Label htmlFor="lic-extend-days">{t('licenses.drawer.extendDays')}</Label>
                        <Input
                          id="lic-extend-days"
                          type="number"
                          min={1}
                          max={3650}
                          value={extendDays}
                          onChange={(e) => setExtendDays(e.target.value)}
                        />
                      </div>
                      <Button
                        size="sm"
                        variant="secondary"
                        loading={busyAction === 'extend'}
                        onClick={() =>
                          void runMutation('extend', `/api/v1/admin/licenses/${activeDetail.id}/extend`, {
                            addSeconds: Math.max(1, Number(extendDays) || 30) * 86400,
                            reason: reason || undefined,
                          })
                        }
                      >
                        {t('licenses.action.extend')}
                      </Button>
                    </div>
                  ) : null}

                  {/* Usage + Transfer (Admin only) */}
                  {canAdmin && !isRevoked ? (
                    <>
                      <div className="flex flex-wrap items-end gap-2 border-t border-border pt-3">
                        <div className="w-24 space-y-1">
                          <Label htmlFor="lic-usage-amt">{t('licenses.drawer.amount')}</Label>
                          <Input
                            id="lic-usage-amt"
                            type="number"
                            min={1}
                            value={usageAmount}
                            onChange={(e) => setUsageAmount(e.target.value)}
                          />
                        </div>
                        <Button
                          size="sm"
                          variant="outline"
                          loading={busyAction === 'usage-inc'}
                          onClick={() =>
                            void runMutation(
                              'usage-inc',
                              `/api/v1/admin/licenses/${activeDetail.id}/usage`,
                              {
                                action: 'increment',
                                amount: Math.max(1, Number(usageAmount) || 1),
                              },
                            )
                          }
                        >
                          {t('licenses.drawer.usageInc')}
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          loading={busyAction === 'usage-dec'}
                          onClick={() =>
                            void runMutation(
                              'usage-dec',
                              `/api/v1/admin/licenses/${activeDetail.id}/usage`,
                              {
                                action: 'decrement',
                                amount: Math.max(1, Number(usageAmount) || 1),
                              },
                            )
                          }
                        >
                          {t('licenses.drawer.usageDec')}
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          loading={busyAction === 'usage-reset'}
                          onClick={() =>
                            void runMutation(
                              'usage-reset',
                              `/api/v1/admin/licenses/${activeDetail.id}/usage`,
                              { action: 'reset' },
                            )
                          }
                        >
                          {t('licenses.drawer.usageReset')}
                        </Button>
                      </div>

                      <div className="space-y-2 border-t border-border pt-3">
                        <div className="text-xs font-medium text-muted-foreground">
                          {t('licenses.action.transfer')}
                        </div>
                        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                          <SelectNative
                            aria-label={t('licenses.drawer.targetPolicy')}
                            value={transferPolicyId}
                            onChange={(e) => setTransferPolicyId(e.target.value)}
                          >
                            {productPolicies.map((p) => (
                              <option key={p.id} value={p.id}>
                                {p.name} ({p.model})
                              </option>
                            ))}
                          </SelectNative>
                          <Input
                            value={transferUserId}
                            onChange={(e) => setTransferUserId(e.target.value)}
                            placeholder={t('licenses.drawer.targetUserUuid')}
                          />
                        </div>
                        <Button
                          size="sm"
                          variant="secondary"
                          loading={busyAction === 'transfer'}
                          onClick={() => {
                            const body: Record<string, unknown> = {
                              newPolicyId: transferPolicyId || undefined,
                              reason: reason || undefined,
                            };
                            if (transferUserId.trim()) body.newUserId = transferUserId.trim();
                            void runMutation(
                              'transfer',
                              `/api/v1/admin/licenses/${activeDetail.id}/transfer`,
                              body,
                            );
                          }}
                        >
                          {t('licenses.action.transfer')}
                        </Button>
                      </div>
                    </>
                  ) : null}
                </div>
              ) : null}
            </TabsContent>

            {/* Entitlements (with optional expiresAt + maxUses overrides) */}
            <TabsContent value="entitlements" className="space-y-3">
              {canAdmin && !isRevoked && productEntitlements.length > 0 ? (
                <div className="space-y-2.5 rounded-lg border border-border bg-card p-3">
                  <div className="space-y-1">
                    <Label htmlFor="lic-add-ent">{t('licenses.drawer.attachEntitlement')}</Label>
                    <SelectNative
                      id="lic-add-ent"
                      value={selectedEntId}
                      onChange={(e) => setSelectedEntId(e.target.value)}
                    >
                      {productEntitlements.map((e) => (
                        <option key={e.id} value={e.id}>
                          {e.name} ({e.slug})
                        </option>
                      ))}
                    </SelectNative>
                  </div>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    <div className="space-y-1">
                      <Label htmlFor="lic-ent-exp">{t('licenses.drawer.entExpiresAt')}</Label>
                      <Input
                        id="lic-ent-exp"
                        type="datetime-local"
                        value={entExpiresAt}
                        onChange={(e) => setEntExpiresAt(e.target.value)}
                        className="font-mono text-xs"
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="lic-ent-maxu">{t('licenses.drawer.entMaxUses')}</Label>
                      <Input
                        id="lic-ent-maxu"
                        type="number"
                        min={1}
                        value={entMaxUses}
                        onChange={(e) => setEntMaxUses(e.target.value)}
                        placeholder={t('common.unlimited')}
                      />
                    </div>
                  </div>
                  <Button
                    size="sm"
                    loading={busyAction === 'attach-ent'}
                    onClick={() => {
                      if (!selectedEntId) return;
                      const body: Record<string, unknown> = {
                        entitlementId: selectedEntId,
                      };
                      if (entExpiresAt.trim()) {
                        body.expiresAt = new Date(entExpiresAt).toISOString();
                      }
                      if (entMaxUses.trim()) {
                        body.maxUses = Math.trunc(Number(entMaxUses));
                      }
                      void runMutation(
                        'attach-ent',
                        `/api/v1/admin/licenses/${activeDetail.id}/entitlements`,
                        body,
                      ).then(() => {
                        setEntExpiresAt('');
                        setEntMaxUses('');
                      });
                    }}
                  >
                    <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t('licenses.drawer.attach')}</span>
                  </Button>
                </div>
              ) : null}

              {activeDetail.entitlements.length === 0 ? (
                <div className="rounded-lg border border-dashed border-border p-6 text-center text-xs text-muted-foreground">
                  {t('common.noData')}
                </div>
              ) : (
                <div className="space-y-2">
                  {activeDetail.entitlements.map((ent) => (
                    <div
                      key={ent.entitlementId}
                      className="flex items-center justify-between gap-2 rounded-lg border border-border bg-card px-3.5 py-2.5 text-xs"
                    >
                      <div className="min-w-0">
                        <div className="font-medium text-foreground">{ent.name}</div>
                        <div className="font-mono text-[11px] text-muted-foreground">
                          {ent.slug} · {t('licenses.col.uses')}: {ent.uses}
                          {ent.maxUses !== null ? `/${ent.maxUses}` : ''}
                          {ent.expiresAt
                            ? ` · ${formatDateTime(ent.expiresAt, locale)}`
                            : ''}
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <StatusBadge
                          variant={ent.active ? 'success' : 'neutral'}
                          label={ent.active ? t('status.active') : t('status.inactive')}
                        />
                        {canAdmin && !isRevoked ? (
                          <button
                            type="button"
                            aria-label={t('licenses.drawer.removeEntitlement', { slug: ent.slug })}
                            title={t('common.delete')}
                            onClick={() =>
                              void runMutation(
                                'detach-ent',
                                `/api/v1/admin/licenses/${activeDetail.id}/entitlements/${ent.entitlementId}`,
                                {},
                                'DELETE',
                              )
                            }
                            className="rounded p-1 text-muted-foreground hover:bg-accent hover:text-status-danger-fg"
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                        ) : null}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </TabsContent>

            {/* Bound Machines */}
            <TabsContent value="machines" className="space-y-2">
              {machines.length === 0 ? (
                <div className="rounded-lg border border-dashed border-border p-6 text-center text-xs text-muted-foreground">
                  {t('common.noData')}
                </div>
              ) : (
                machines.map((m) => (
                  <div
                    key={m.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-card px-3.5 py-2.5 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-foreground">
                        {m.name || m.platform || t('licenses.drawer.unnamedMachine')}
                      </div>
                      <div className="font-mono text-[11px] text-muted-foreground">
                        {truncateMiddle(m.fingerprintHash, 12, 8)} · {m.ipAddress ?? '—'}
                      </div>
                    </div>
                    <StatusBadge
                      variant={mapDomainStatusToVariant(m.status)}
                      label={translateDomainStatus(m.status, t)}
                    />
                  </div>
                ))
              )}
            </TabsContent>

            {/* Audit History */}
            <TabsContent value="history" className="space-y-2">
              {history.length === 0 ? (
                <div className="rounded-lg border border-dashed border-border p-6 text-center text-xs text-muted-foreground">
                  {t('common.noData')}
                </div>
              ) : (
                history.map((h) => (
                  <div
                    key={h.id}
                    className="rounded-lg border border-border bg-card px-3.5 py-2.5 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-medium text-foreground">{h.action}</span>
                      <span className="font-mono text-[11px] tabular-nums text-subtle-foreground">
                        {formatDateTime(h.createdAt, locale)}
                      </span>
                    </div>
                    {h.reason ? <div className="mt-1 text-muted-foreground">{h.reason}</div> : null}
                  </div>
                ))
              )}
            </TabsContent>

            {/* Offline Certificate Export */}
            {canOffline ? (
              <TabsContent value="offline" className="space-y-3">
                {offlineDisabledByPolicy ? (
                  <div
                    role="status"
                    data-testid="offline-disabled-notice"
                    className="flex items-start gap-2 rounded-lg border border-status-info-border bg-status-info-bg p-3 text-xs text-status-info-fg"
                  >
                    <Info className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>{t('licenses.drawer.offlineDisabledByPolicy')}</span>
                  </div>
                ) : null}

                <div className="space-y-3 rounded-lg border border-border bg-card p-3.5">
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <div className="space-y-1">
                      <Label htmlFor="cert-domain">{t('licenses.drawer.offlineDomain')}</Label>
                      <SelectNative
                        id="cert-domain"
                        disabled={offlineDisabledByPolicy}
                        value={certDomain}
                        onChange={(e) => setCertDomain(e.target.value as OfflineCertDomain)}
                      >
                        <option value="license">license</option>
                        <option value="machine">machine</option>
                        <option value="borrow">borrow</option>
                        <option value="refresh">refresh</option>
                      </SelectNative>
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="cert-alg">{t('licenses.drawer.offlineAlg')}</Label>
                      <SelectNative
                        id="cert-alg"
                        disabled={offlineDisabledByPolicy}
                        value={certAlg}
                        onChange={(e) => {
                          const next = e.target.value as OfflineCertAlg;
                          setCertAlg(next);
                          if (next !== 'aes-256-gcm+ed25519') {
                            setCertIncludeSecrets(false);
                          }
                        }}
                      >
                        <option value="base64+ed25519">base64+ed25519</option>
                        <option value="aes-256-gcm+ed25519">aes-256-gcm+ed25519</option>
                      </SelectNative>
                    </div>
                  </div>

                  {certAlg === 'aes-256-gcm+ed25519' ? (
                    <div className="space-y-1">
                      <Label htmlFor="cert-key">{t('licenses.drawer.offlinePlaintextKey')}</Label>
                      <Input
                        id="cert-key"
                        disabled={offlineDisabledByPolicy}
                        value={certLicenseKey}
                        onChange={(e) => setCertLicenseKey(e.target.value)}
                        placeholder="PREFIX-XXXXX-XXXXX-XXXXX-XXXXX-CC"
                        className="font-mono"
                      />
                    </div>
                  ) : null}

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <div className="space-y-1">
                      <Label htmlFor="cert-fp">{t('licenses.drawer.offlineFingerprint')}</Label>
                      <Input
                        id="cert-fp"
                        disabled={offlineDisabledByPolicy}
                        value={certFingerprint}
                        onChange={(e) => setCertFingerprint(e.target.value)}
                        placeholder="HWID"
                        className="font-mono"
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="cert-ttl">{t('licenses.drawer.offlineTtl')}</Label>
                      <Input
                        id="cert-ttl"
                        type="number"
                        min={1}
                        disabled={offlineDisabledByPolicy}
                        value={certTtlSeconds}
                        onChange={(e) => setCertTtlSeconds(e.target.value)}
                      />
                    </div>
                  </div>

                  {rbac.canIncludeOfflineCertSecrets(user?.role) &&
                  certAlg === 'aes-256-gcm+ed25519' ? (
                    <div className="flex items-center justify-between gap-2 pt-1">
                      <Label htmlFor="cert-secrets">
                        {t('licenses.drawer.offlineIncludeSecrets')}
                      </Label>
                      <Switch
                        id="cert-secrets"
                        aria-label={t('licenses.drawer.offlineIncludeSecrets')}
                        disabled={offlineDisabledByPolicy}
                        checked={certIncludeSecrets}
                        onCheckedChange={setCertIncludeSecrets}
                      />
                    </div>
                  ) : null}

                  <div className="flex flex-wrap gap-2 pt-1">
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={offlineDisabledByPolicy}
                      loading={busyAction === 'offline-cert'}
                      onClick={() => void handleIssueOfflineCert(false)}
                    >
                      <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>{t('licenses.drawer.offlinePreview')}</span>
                    </Button>
                    <Button
                      size="sm"
                      disabled={offlineDisabledByPolicy}
                      loading={busyAction === 'offline-cert'}
                      onClick={() => void handleIssueOfflineCert(true)}
                    >
                      <Download className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>{t('licenses.drawer.offlineDownload')}</span>
                    </Button>
                  </div>
                </div>

                {certPreview ? (
                  <div className="space-y-2 rounded-lg border border-border bg-card p-3.5">
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-mono text-muted-foreground">
                        kid: {certPreview.kid}
                      </span>
                      <CopyButton value={certPreview.pem} label="PEM" />
                    </div>
                    <pre className="max-h-48 overflow-auto rounded border border-border bg-background p-2.5 font-mono text-[11px] text-foreground">
                      {certPreview.pem}
                    </pre>
                  </div>
                ) : null}
              </TabsContent>
            ) : null}
          </Tabs>
        )}
      </SlideOverDrawer>

      {/* Destructive ConfirmDialog for Revoke / Ban */}
      <ConfirmDialog
        open={Boolean(confirmAction)}
        onOpenChange={(open) => {
          if (!open) setConfirmAction(null);
        }}
        title={
          confirmAction === 'revoke'
            ? `${t('licenses.action.revoke')} — ${activeDetail?.keyMasked ?? summaryLicense?.keyMasked ?? ''}`
            : `${t('licenses.action.ban')} — ${activeDetail?.keyMasked ?? summaryLicense?.keyMasked ?? ''}`
        }
        description={
          confirmAction === 'revoke'
            ? t('licenses.drawer.revokeConfirmDesc')
            : t('licenses.drawer.banConfirmDesc')
        }
        confirmLabel={
          confirmAction === 'revoke' ? t('licenses.action.revoke') : t('licenses.action.ban')
        }
        cancelLabel={t('common.cancel')}
        destructive
        loading={busyAction === 'revoke' || busyAction === 'ban'}
        onConfirm={() => void handleConfirmDestructive()}
      />
    </>
  );
}
