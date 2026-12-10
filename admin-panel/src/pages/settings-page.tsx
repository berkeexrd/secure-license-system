import { useCallback, useEffect, useState, type FormEvent } from 'react';
import QRCode from 'qrcode';
import { toast } from 'sonner';
import {
  AlertTriangle,
  DatabaseBackup,
  Download,
  KeyRound,
  Lock,
  Save,
  ShieldCheck,
  Sliders,
} from 'lucide-react';
import {
  apiDownloadBlob,
  apiRequest,
  ApiError,
  setCsrfToken,
  triggerBrowserDownload,
} from '@/lib/api';
import { useAuth } from '@/contexts/auth-context';
import { useI18n, type TranslationKey } from '@/i18n';
import { rbac } from '@/lib/rbac';
import { evaluatePasswordStrength, formatBytes } from '@/lib/format';
import { PageHeader } from '@/components/layout/page-header';
import { SpotlightCard } from '@/components/21st/spotlight-card';
import { Button } from '@/components/ui/button';
import { Input, Label, SelectNative } from '@/components/ui/input';
import { Checkbox, Switch } from '@/components/ui/switch';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Modal } from '@/components/ui/dialog';
import { StatusBadge } from '@/components/ui/status-badge';
import { CopyButton } from '@/components/ui/copy-button';
import type {
  AnomalyAction,
  ChangePasswordData,
  SystemSettingRecord,
  TotpEnableData,
  TotpSetupData,
} from '@/types/api';

interface OperationalSettingsForm {
  maintenance_mode: boolean;
  allow_registration: boolean;
  max_login_attempts: number;
  lockout_duration_seconds: number;
  max_concurrent_admin_sessions: number;
  admin_session_ttl_seconds: number;
  file_chunk_size_min: number;
  file_chunk_size_default: number;
  file_chunk_size_max: number;
  default_offline_cert_ttl_seconds: number;
  audit_checkpoint_interval: number;
  clock_skew_ms: number;
  default_lease_ttl_seconds: number;
  default_heartbeat_interval_seconds: number;
  anomaly_ip_hopping_threshold_1h: number;
  anomaly_brute_force_threshold_5m: number;
  anomaly_replay_spike_threshold_10m: number;
  anomaly_default_action: AnomalyAction;
}

const DEFAULT_SETTINGS: OperationalSettingsForm = {
  maintenance_mode: false,
  allow_registration: true,
  max_login_attempts: 5,
  lockout_duration_seconds: 900,
  max_concurrent_admin_sessions: 10,
  admin_session_ttl_seconds: 28800,
  file_chunk_size_min: 4096,
  file_chunk_size_default: 65536,
  file_chunk_size_max: 262144,
  default_offline_cert_ttl_seconds: 259200,
  audit_checkpoint_interval: 1000,
  clock_skew_ms: 300000,
  default_lease_ttl_seconds: 600,
  default_heartbeat_interval_seconds: 120,
  anomaly_ip_hopping_threshold_1h: 5,
  anomaly_brute_force_threshold_5m: 20,
  anomaly_replay_spike_threshold_10m: 5,
  anomaly_default_action: 'FLAG_ALERT',
};

const NUMERIC_SETTING_META: Array<{
  key: Exclude<
    keyof OperationalSettingsForm,
    'maintenance_mode' | 'allow_registration' | 'anomaly_default_action'
  >;
  labelKey: TranslationKey;
  min: number;
  max: number;
}> = [
  { key: 'max_login_attempts', labelKey: 'settings.op.max_login_attempts', min: 1, max: 100 },
  { key: 'lockout_duration_seconds', labelKey: 'settings.op.lockout_duration_seconds', min: 10, max: 86400 },
  { key: 'max_concurrent_admin_sessions', labelKey: 'settings.op.max_concurrent_admin_sessions', min: 1, max: 100 },
  { key: 'admin_session_ttl_seconds', labelKey: 'settings.op.admin_session_ttl_seconds', min: 300, max: 2592000 },
  { key: 'file_chunk_size_min', labelKey: 'settings.op.file_chunk_size_min', min: 4096, max: 262144 },
  { key: 'file_chunk_size_default', labelKey: 'settings.op.file_chunk_size_default', min: 4096, max: 262144 },
  { key: 'file_chunk_size_max', labelKey: 'settings.op.file_chunk_size_max', min: 4096, max: 262144 },
  { key: 'default_offline_cert_ttl_seconds', labelKey: 'settings.op.default_offline_cert_ttl_seconds', min: 60, max: 315360000 },
  { key: 'audit_checkpoint_interval', labelKey: 'settings.op.audit_checkpoint_interval', min: 1, max: 1000000 },
  { key: 'clock_skew_ms', labelKey: 'settings.op.clock_skew_ms', min: 1000, max: 3600000 },
  { key: 'default_lease_ttl_seconds', labelKey: 'settings.op.default_lease_ttl_seconds', min: 10, max: 2592000 },
  { key: 'default_heartbeat_interval_seconds', labelKey: 'settings.op.default_heartbeat_interval_seconds', min: 5, max: 86400 },
  { key: 'anomaly_ip_hopping_threshold_1h', labelKey: 'settings.op.anomaly_ip_hopping_threshold_1h', min: 1, max: 10000 },
  { key: 'anomaly_brute_force_threshold_5m', labelKey: 'settings.op.anomaly_brute_force_threshold_5m', min: 1, max: 10000 },
  { key: 'anomaly_replay_spike_threshold_10m', labelKey: 'settings.op.anomaly_replay_spike_threshold_10m', min: 1, max: 10000 },
];

function hydrateSettingsForm(records: SystemSettingRecord[]): OperationalSettingsForm {
  const map = new Map(records.map((r) => [r.settingKey, r.settingValue]));
  const readBool = (k: string, def: boolean) => {
    const v = map.get(k);
    if (v === undefined) return def;
    return v === 'true' || v === '1';
  };
  const readInt = (k: string, def: number) => {
    const v = map.get(k);
    if (v === undefined) return def;
    const n = Number(v);
    return Number.isFinite(n) ? Math.trunc(n) : def;
  };
  const rawAction = map.get('anomaly_default_action');
  const action: AnomalyAction =
    rawAction === 'LOG_ONLY' ||
    rawAction === 'FLAG_ALERT' ||
    rawAction === 'AUTO_SUSPEND' ||
    rawAction === 'AUTO_BAN'
      ? rawAction
      : DEFAULT_SETTINGS.anomaly_default_action;

  return {
    maintenance_mode: readBool('maintenance_mode', DEFAULT_SETTINGS.maintenance_mode),
    allow_registration: readBool('allow_registration', DEFAULT_SETTINGS.allow_registration),
    max_login_attempts: readInt('max_login_attempts', DEFAULT_SETTINGS.max_login_attempts),
    lockout_duration_seconds: readInt('lockout_duration_seconds', DEFAULT_SETTINGS.lockout_duration_seconds),
    max_concurrent_admin_sessions: readInt(
      'max_concurrent_admin_sessions',
      DEFAULT_SETTINGS.max_concurrent_admin_sessions,
    ),
    admin_session_ttl_seconds: readInt('admin_session_ttl_seconds', DEFAULT_SETTINGS.admin_session_ttl_seconds),
    file_chunk_size_min: readInt('file_chunk_size_min', DEFAULT_SETTINGS.file_chunk_size_min),
    file_chunk_size_default: readInt('file_chunk_size_default', DEFAULT_SETTINGS.file_chunk_size_default),
    file_chunk_size_max: readInt('file_chunk_size_max', DEFAULT_SETTINGS.file_chunk_size_max),
    default_offline_cert_ttl_seconds: readInt(
      'default_offline_cert_ttl_seconds',
      DEFAULT_SETTINGS.default_offline_cert_ttl_seconds,
    ),
    audit_checkpoint_interval: readInt('audit_checkpoint_interval', DEFAULT_SETTINGS.audit_checkpoint_interval),
    clock_skew_ms: readInt('clock_skew_ms', DEFAULT_SETTINGS.clock_skew_ms),
    default_lease_ttl_seconds: readInt('default_lease_ttl_seconds', DEFAULT_SETTINGS.default_lease_ttl_seconds),
    default_heartbeat_interval_seconds: readInt(
      'default_heartbeat_interval_seconds',
      DEFAULT_SETTINGS.default_heartbeat_interval_seconds,
    ),
    anomaly_ip_hopping_threshold_1h: readInt(
      'anomaly_ip_hopping_threshold_1h',
      DEFAULT_SETTINGS.anomaly_ip_hopping_threshold_1h,
    ),
    anomaly_brute_force_threshold_5m: readInt(
      'anomaly_brute_force_threshold_5m',
      DEFAULT_SETTINGS.anomaly_brute_force_threshold_5m,
    ),
    anomaly_replay_spike_threshold_10m: readInt(
      'anomaly_replay_spike_threshold_10m',
      DEFAULT_SETTINGS.anomaly_replay_spike_threshold_10m,
    ),
    anomaly_default_action: action,
  };
}

export function SettingsPage() {
  const { user, updateUser, forceUnauthenticated } = useAuth();
  const { t } = useI18n();

  const canViewSettings = rbac.canViewSystemSettings(user?.role);
  const canEditSettings = rbac.canEditSystemSettings(user?.role);
  const canBackup = rbac.canCreateBackup(user?.role);

  // Operational settings
  const [settingsForm, setSettingsForm] = useState<OperationalSettingsForm>(DEFAULT_SETTINGS);
  const [loadingSettings, setLoadingSettings] = useState(false);
  const [savingSettings, setSavingSettings] = useState(false);

  // Backup state
  const [backupBusy, setBackupBusy] = useState(false);
  const [lastBackup, setLastBackup] = useState<{
    sha256: string;
    createdAt: string;
    sizeBytes?: number;
  } | null>(null);

  // Password change state
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [keepSession, setKeepSession] = useState(true);
  const [changingPw, setChangingPw] = useState(false);

  // TOTP 2FA state
  const [totpSetup, setTotpSetup] = useState<TotpSetupData | null>(null);
  const [totpQrDataUrl, setTotpQrDataUrl] = useState<string | null>(null);
  const [totpVerifyCode, setTotpVerifyCode] = useState('');
  const [totpDisablePw, setTotpDisablePw] = useState('');
  const [totpDisableCode, setTotpDisableCode] = useState('');
  const [totpBusy, setTotpBusy] = useState(false);
  const [backupCodes, setBackupCodes] = useState<string[] | null>(null);
  const [backupCodesAck, setBackupCodesAck] = useState(false);

  const loadSettings = useCallback(async () => {
    if (!canViewSettings) return;
    setLoadingSettings(true);
    try {
      const res = await apiRequest<SystemSettingRecord[]>('/api/v1/admin/settings');
      setSettingsForm(hydrateSettingsForm(res.data));
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.network'));
    } finally {
      setLoadingSettings(false);
    }
  }, [canViewSettings, t]);

  useEffect(() => {
    if (canViewSettings) void loadSettings();
  }, [canViewSettings, loadSettings]);

  const chunkBoundsValid =
    settingsForm.file_chunk_size_min >= 4096 &&
    settingsForm.file_chunk_size_min <= settingsForm.file_chunk_size_default &&
    settingsForm.file_chunk_size_default <= settingsForm.file_chunk_size_max &&
    settingsForm.file_chunk_size_max <= 262144;

  const handleSaveSettings = async (e: FormEvent) => {
    e.preventDefault();
    if (!chunkBoundsValid) {
      toast.error(t('settings.runtime.chunkBoundsError'));
      return;
    }
    setSavingSettings(true);
    try {
      // Send exact native JSON types (booleans, integers, string enum)
      const res = await apiRequest<SystemSettingRecord[]>('/api/v1/admin/settings', {
        method: 'PATCH',
        body: { ...settingsForm },
      });
      setSettingsForm(hydrateSettingsForm(res.data));
      toast.success('Operational settings updated');
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setSavingSettings(false);
    }
  };

  const handleDownloadBackup = async () => {
    setBackupBusy(true);
    try {
      const { blob, filename, headers } = await apiDownloadBlob('/api/v1/admin/backup', {
        method: 'POST',
        query: { format: 'stream' },
        body: {},
      });
      const sha256 = headers.get('x-content-sha256') ?? '—';
      const createdAt = headers.get('x-backup-created-at') ?? new Date().toISOString();
      setLastBackup({ sha256, createdAt, sizeBytes: blob.size });
      triggerBrowserDownload(blob, filename ?? `sls-backup-${Date.now()}.slsbk`);
      toast.success('Encrypted .slsbk backup downloaded');
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setBackupBusy(false);
    }
  };

  const handleCheckBackupMeta = async () => {
    setBackupBusy(true);
    try {
      const res = await apiRequest<{
        sizeBytes: number;
        sha256: string;
        createdAt: string;
        format: string;
      }>('/api/v1/admin/backup', {
        method: 'POST',
        query: { format: 'json' },
        body: {},
      });
      setLastBackup({
        sha256: res.data.sha256,
        createdAt: res.data.createdAt,
        sizeBytes: res.data.sizeBytes,
      });
      toast.success(`Backup verified (${formatBytes(res.data.sizeBytes)})`);
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setBackupBusy(false);
    }
  };

  const pwChecks = evaluatePasswordStrength(newPassword);
  const pwMatches = newPassword.length > 0 && newPassword === confirmPassword;

  const handleChangePassword = async (e: FormEvent) => {
    e.preventDefault();
    if (!pwChecks.valid || !pwMatches) return;
    setChangingPw(true);
    try {
      const res = await apiRequest<ChangePasswordData>('/api/v1/admin/auth/change-password', {
        method: 'POST',
        body: {
          currentPassword,
          newPassword,
          keepCurrentSession: keepSession,
        },
      });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      if (res.data.csrfToken) {
        setCsrfToken(res.data.csrfToken);
        toast.success('Password updated and session rotated seamlessly');
      } else if (res.data.reauthRequired) {
        toast.success('Password updated — please sign in again');
        forceUnauthenticated();
      }
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setChangingPw(false);
    }
  };

  const handleTotpSetup = async () => {
    setTotpBusy(true);
    try {
      const res = await apiRequest<TotpSetupData>('/api/v1/admin/auth/totp/setup', {
        method: 'POST',
        body: {},
      });
      setTotpSetup(res.data);
      const dataUrl = await QRCode.toDataURL(res.data.otpauthUri, {
        width: 220,
        margin: 2,
        color: { dark: '#09090B', light: '#FFFFFF' },
      });
      setTotpQrDataUrl(dataUrl);
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setTotpBusy(false);
    }
  };

  const handleTotpEnable = async (e: FormEvent) => {
    e.preventDefault();
    setTotpBusy(true);
    try {
      const res = await apiRequest<TotpEnableData>('/api/v1/admin/auth/totp/enable', {
        method: 'POST',
        body: { code: totpVerifyCode.trim() },
      });
      setCsrfToken(res.data.csrfToken);
      updateUser((prev) => (prev ? { ...prev, totpEnabled: true } : prev));
      setTotpSetup(null);
      setTotpQrDataUrl(null);
      setTotpVerifyCode('');
      setBackupCodesAck(false);
      setBackupCodes(res.data.backupCodes);
      toast.success('TOTP 2FA enabled and session rotated');
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setTotpBusy(false);
    }
  };

  const handleTotpDisable = async (e: FormEvent) => {
    e.preventDefault();
    setTotpBusy(true);
    try {
      await apiRequest('/api/v1/admin/auth/totp/disable', {
        method: 'POST',
        body: {
          currentPassword: totpDisablePw,
          code: totpDisableCode.trim(),
        },
      });
      updateUser((prev) => (prev ? { ...prev, totpEnabled: false } : prev));
      setTotpDisablePw('');
      setTotpDisableCode('');
      toast.success('TOTP 2FA disabled');
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t('errors.generic'));
    } finally {
      setTotpBusy(false);
    }
  };

  const downloadBackupCodesTxt = () => {
    if (!backupCodes) return;
    const blob = new Blob([backupCodes.join('\n') + '\n'], { type: 'text/plain;charset=utf-8' });
    triggerBrowserDownload(blob, 'sls-totp-backup-codes.txt');
  };

  return (
    <div className="min-w-0 space-y-5">
      <PageHeader title={t('settings.title')} subtitle={t('settings.subtitle')} />

      <Tabs defaultValue="account">
        <TabsList>
          <TabsTrigger value="account">
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t('settings.tab.account')}</span>
          </TabsTrigger>
          {canViewSettings ? (
            <TabsTrigger value="runtime">
              <Sliders className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t('settings.tab.runtime')}</span>
            </TabsTrigger>
          ) : null}
          {canBackup ? (
            <TabsTrigger value="backup">
              <DatabaseBackup className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t('settings.tab.backup')}</span>
            </TabsTrigger>
          ) : null}
        </TabsList>

        {/* Account Security: Password + TOTP 2FA */}
        <TabsContent value="account">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {/* Change Password */}
            <SpotlightCard className="p-5">
              <h2 className="flex items-center gap-2 text-sm font-semibold text-foreground">
                <Lock className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
                <span>{t('settings.password.title')}</span>
              </h2>
              <form
                onSubmit={(e) => void handleChangePassword(e)}
                className="mt-4 space-y-3"
              >
                <div className="space-y-1">
                  <Label htmlFor="pw-current">{t('settings.password.current')}</Label>
                  <Input
                    id="pw-current"
                    type="password"
                    required
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <Label htmlFor="pw-new">{t('settings.password.new')}</Label>
                  <Input
                    id="pw-new"
                    type="password"
                    required
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                  />
                  <div className="flex flex-wrap gap-2 pt-1 text-[11px]">
                    <span className={pwChecks.length ? 'text-status-success-fg' : 'text-subtle-foreground'}>
                      {t('settings.password.ruleLength')}
                    </span>
                    <span className={pwChecks.upper ? 'text-status-success-fg' : 'text-subtle-foreground'}>
                      {t('settings.password.ruleUpper')}
                    </span>
                    <span className={pwChecks.lower ? 'text-status-success-fg' : 'text-subtle-foreground'}>
                      {t('settings.password.ruleLower')}
                    </span>
                    <span className={pwChecks.digit ? 'text-status-success-fg' : 'text-subtle-foreground'}>
                      {t('settings.password.ruleDigit')}
                    </span>
                    <span className={pwChecks.symbol ? 'text-status-success-fg' : 'text-subtle-foreground'}>
                      {t('settings.password.ruleSymbol')}
                    </span>
                  </div>
                </div>
                <div className="space-y-1">
                  <Label htmlFor="pw-confirm">{t('settings.password.confirm')}</Label>
                  <Input
                    id="pw-confirm"
                    type="password"
                    required
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                  />
                </div>
                <div className="flex items-center justify-between gap-2 rounded-md border border-border bg-background px-3 py-2">
                  <Label htmlFor="pw-keep">{t('settings.password.keepSession')}</Label>
                  <Switch
                    id="pw-keep"
                    aria-label={t('settings.password.keepSession')}
                    checked={keepSession}
                    onCheckedChange={setKeepSession}
                  />
                </div>
                <Button
                  type="submit"
                  loading={changingPw}
                  disabled={!currentPassword || !pwChecks.valid || !pwMatches}
                >
                  {t('settings.password.submit')}
                </Button>
              </form>
            </SpotlightCard>

            {/* TOTP 2FA Management */}
            <SpotlightCard className="p-5">
              <div className="flex items-center justify-between gap-2">
                <h2 className="flex items-center gap-2 text-sm font-semibold text-foreground">
                  <KeyRound className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
                  <span>{t('settings.totp.title')}</span>
                </h2>
                <StatusBadge
                  variant={user?.totpEnabled ? 'success' : 'neutral'}
                  label={
                    user?.totpEnabled
                      ? t('settings.totp.enabled')
                      : t('settings.totp.disabled')
                  }
                />
              </div>

              {user?.totpEnabled ? (
                <form
                  onSubmit={(e) => void handleTotpDisable(e)}
                  className="mt-4 space-y-3"
                >
                  <p className="text-xs text-muted-foreground">
                    {t('settings.totp.activeDesc')}
                  </p>
                  <div className="space-y-1">
                    <Label htmlFor="totp-dis-pw">{t('settings.password.current')}</Label>
                    <Input
                      id="totp-dis-pw"
                      type="password"
                      required
                      value={totpDisablePw}
                      onChange={(e) => setTotpDisablePw(e.target.value)}
                    />
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="totp-dis-code">{t('auth.totpCode')}</Label>
                    <Input
                      id="totp-dis-code"
                      required
                      value={totpDisableCode}
                      onChange={(e) => setTotpDisableCode(e.target.value)}
                      className="font-mono"
                    />
                  </div>
                  <Button type="submit" variant="destructive" loading={totpBusy}>
                    {t('settings.totp.disable')}
                  </Button>
                </form>
              ) : totpSetup ? (
                <form
                  onSubmit={(e) => void handleTotpEnable(e)}
                  className="mt-4 space-y-3.5"
                >
                  {totpQrDataUrl ? (
                    <div className="flex justify-center rounded-lg border border-border bg-white p-3">
                      <img
                        src={totpQrDataUrl}
                        alt={t('settings.totp.qrAlt')}
                        width={200}
                        height={200}
                        className="h-[200px] w-[200px]"
                      />
                    </div>
                  ) : null}

                  <div className="space-y-1">
                    <Label>{t('settings.totp.manualSecret')}</Label>
                    <div className="flex items-center justify-between gap-2 rounded-md border border-border bg-background px-3 py-2">
                      <code className="break-all font-mono text-xs text-foreground">
                        {totpSetup.secretBase32}
                      </code>
                      <CopyButton value={totpSetup.secretBase32} />
                    </div>
                  </div>

                  <div className="space-y-1">
                    <Label htmlFor="totp-en-code">{t('settings.totp.enterCode')}</Label>
                    <Input
                      id="totp-en-code"
                      required
                      value={totpVerifyCode}
                      onChange={(e) => setTotpVerifyCode(e.target.value)}
                      placeholder="123456"
                      className="font-mono tracking-widest"
                    />
                  </div>

                  <div className="flex gap-2">
                    <Button type="submit" loading={totpBusy}>
                      {t('settings.totp.enable')}
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() => {
                        setTotpSetup(null);
                        setTotpQrDataUrl(null);
                      }}
                    >
                      {t('common.cancel')}
                    </Button>
                  </div>
                </form>
              ) : (
                <div className="mt-4 space-y-3">
                  <p className="text-xs text-muted-foreground">
                    {t('settings.totp.setupDesc')}
                  </p>
                  <Button
                    type="button"
                    loading={totpBusy}
                    onClick={() => void handleTotpSetup()}
                  >
                    {t('settings.totp.setup')}
                  </Button>
                </div>
              )}
            </SpotlightCard>
          </div>
        </TabsContent>

        {/* Operational Runtime Settings (18 keys) */}
        {canViewSettings ? (
          <TabsContent value="runtime">
            <SpotlightCard className="p-5">
              {loadingSettings ? (
                <div className="py-10 text-center text-xs text-muted-foreground">
                  {t('common.loading')}
                </div>
              ) : (
                <form onSubmit={(e) => void handleSaveSettings(e)} className="space-y-5">
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    <div className="flex items-center justify-between gap-3 rounded-lg border border-border bg-background p-3.5">
                      <div>
                        <Label htmlFor="set-maint" className="text-sm text-foreground">
                          {t('settings.op.maintenance_mode')}
                        </Label>
                        <p className="mt-0.5 text-[11px] text-muted-foreground">
                          maintenance_mode
                        </p>
                      </div>
                      <Switch
                        id="set-maint"
                        aria-label={t('settings.op.maintenance_mode')}
                        disabled={!canEditSettings}
                        checked={settingsForm.maintenance_mode}
                        onCheckedChange={(v) =>
                          setSettingsForm({ ...settingsForm, maintenance_mode: v })
                        }
                      />
                    </div>

                    <div className="flex items-center justify-between gap-3 rounded-lg border border-border bg-background p-3.5">
                      <div>
                        <Label htmlFor="set-reg" className="text-sm text-foreground">
                          {t('settings.op.allow_registration')}
                        </Label>
                        <p className="mt-0.5 text-[11px] text-muted-foreground">
                          allow_registration
                        </p>
                      </div>
                      <Switch
                        id="set-reg"
                        aria-label={t('settings.op.allow_registration')}
                        disabled={!canEditSettings}
                        checked={settingsForm.allow_registration}
                        onCheckedChange={(v) =>
                          setSettingsForm({ ...settingsForm, allow_registration: v })
                        }
                      />
                    </div>
                  </div>

                  {settingsForm.maintenance_mode ? (
                    <div className="flex items-center gap-2 rounded-lg border border-status-warning-border bg-status-warning-bg px-3.5 py-2.5 text-xs text-status-warning-fg">
                      <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span>{t('settings.runtime.maintenanceWarn')}</span>
                    </div>
                  ) : null}

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
                    {NUMERIC_SETTING_META.map((item) => (
                      <div key={item.key} className="space-y-1">
                        <Label htmlFor={`set-${item.key}`}>{t(item.labelKey)}</Label>
                        <Input
                          id={`set-${item.key}`}
                          type="number"
                          min={item.min}
                          max={item.max}
                          disabled={!canEditSettings}
                          value={settingsForm[item.key]}
                          onChange={(e) =>
                            setSettingsForm({
                              ...settingsForm,
                              [item.key]: Math.trunc(Number(e.target.value) || 0),
                            })
                          }
                          className="font-mono tabular-nums"
                        />
                      </div>
                    ))}

                    <div className="space-y-1">
                      <Label htmlFor="set-anom-action">
                        {t('settings.op.anomaly_default_action')}
                      </Label>
                      <SelectNative
                        id="set-anom-action"
                        disabled={!canEditSettings}
                        value={settingsForm.anomaly_default_action}
                        onChange={(e) =>
                          setSettingsForm({
                            ...settingsForm,
                            anomaly_default_action: e.target.value as AnomalyAction,
                          })
                        }
                      >
                        <option value="LOG_ONLY">LOG_ONLY</option>
                        <option value="FLAG_ALERT">FLAG_ALERT</option>
                        <option value="AUTO_SUSPEND">AUTO_SUSPEND</option>
                        <option value="AUTO_BAN">AUTO_BAN</option>
                      </SelectNative>
                    </div>
                  </div>

                  {!chunkBoundsValid ? (
                    <div className="rounded-md border border-status-danger-border bg-status-danger-bg px-3 py-2 text-xs text-status-danger-fg">
                      {t('settings.runtime.chunkBoundsError')}
                    </div>
                  ) : null}

                  {canEditSettings ? (
                    <Button type="submit" loading={savingSettings} disabled={!chunkBoundsValid}>
                      <Save className="h-4 w-4" aria-hidden="true" />
                      <span>{t('settings.runtime.save')}</span>
                    </Button>
                  ) : (
                    <div className="text-xs text-muted-foreground">{t('common.readOnly')}</div>
                  )}
                </form>
              )}
            </SpotlightCard>
          </TabsContent>
        ) : null}

        {/* Encrypted SQLite Backup */}
        {canBackup ? (
          <TabsContent value="backup">
            <SpotlightCard className="space-y-4 p-5">
              <div>
                <h2 className="text-sm font-semibold text-foreground">
                  {t('settings.backup.title')}
                </h2>
                <p className="mt-1 text-xs text-muted-foreground">
                  {t('settings.backup.subtitle')}
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  loading={backupBusy}
                  onClick={() => void handleDownloadBackup()}
                >
                  <Download className="h-4 w-4" aria-hidden="true" />
                  <span>{t('settings.backup.download')}</span>
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  loading={backupBusy}
                  onClick={() => void handleCheckBackupMeta()}
                >
                  <span>{t('settings.backup.checkMeta')}</span>
                </Button>
              </div>
              {lastBackup ? (
                <div className="space-y-1 rounded-lg border border-border bg-background p-3 font-mono text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-muted-foreground">X-Content-SHA256</span>
                    <CopyButton value={lastBackup.sha256} />
                  </div>
                  <div className="break-all text-foreground">{lastBackup.sha256}</div>
                  <div className="pt-1 text-[11px] text-muted-foreground">
                    {t('settings.backup.created')}: {lastBackup.createdAt}
                    {lastBackup.sizeBytes !== undefined
                      ? ` · ${t('settings.backup.size')}: ${formatBytes(lastBackup.sizeBytes)}`
                      : ''}
                  </div>
                </div>
              ) : null}
            </SpotlightCard>
          </TabsContent>
        ) : null}
      </Tabs>

      {/* One-time TOTP Backup Codes Modal */}
      <Modal
        open={Boolean(backupCodes)}
        onOpenChange={(open) => {
          if (!open && backupCodesAck) {
            setBackupCodes(null);
            setBackupCodesAck(false);
          }
        }}
        preventClose={!backupCodesAck}
        title={t('settings.totp.backupCodesTitle')}
        description={t('common.oneTimeWarning')}
        footer={
          <Button
            disabled={!backupCodesAck}
            onClick={() => {
              setBackupCodes(null);
              setBackupCodesAck(false);
            }}
          >
            {t('common.close')}
          </Button>
        }
      >
        {backupCodes ? (
          <div className="space-y-4">
            <div className="flex flex-wrap gap-2">
              <CopyButton value={backupCodes.join('\n')} size="sm" label={t('common.copy')} />
              <Button size="sm" variant="outline" onClick={downloadBackupCodesTxt}>
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t('settings.totp.downloadBackupCodes')}</span>
              </Button>
            </div>
            <div className="grid grid-cols-2 gap-2 rounded-lg border border-border bg-background p-3 font-mono text-xs text-foreground">
              {backupCodes.map((code) => (
                <div key={code} className="rounded border border-border px-2 py-1 text-center">
                  {code}
                </div>
              ))}
            </div>
            <label className="flex cursor-pointer items-center gap-2 text-xs text-foreground">
              <Checkbox
                aria-label={t('common.acknowledgeSaved')}
                checked={backupCodesAck}
                onCheckedChange={setBackupCodesAck}
              />
              <span>{t('common.acknowledgeSaved')}</span>
            </label>
          </div>
        ) : null}
      </Modal>
    </div>
  );
}
