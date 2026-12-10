import { describe, expect, it } from 'vitest';
import {
  buildPolicyPatchPayload,
  buildVariablePatchPayload,
  isExpectedLogoutDisconnect,
  isExpectedTotpRotationDisconnect,
  parseCustomHeadersJson,
  resolveOfflineCertIncludeSecrets,
  resolveSecurityTab,
} from '@/lib/form-guards';
import { translateDomainStatus } from '@/components/ui/status-helpers';
import { en, type TranslationKey } from '@/i18n/en';
import { tr } from '@/i18n/tr';

describe('buildVariablePatchPayload (M4-B01)', () => {
  it('omits value when editing an existing secret and leaving value blank', () => {
    const res = buildVariablePatchPayload(
      { value: '••••••••', isSecret: true, requiredEntitlement: null },
      { value: '', isSecret: true, requiredEntitlement: 'pro.feature' },
    );
    expect(res).toEqual({
      ok: true,
      payload: { requiredEntitlement: 'pro.feature' },
    });
  });

  it('blocks toggling isSecret from true -> false without a replacement value', () => {
    const res = buildVariablePatchPayload(
      { value: '••••••••', isSecret: true, requiredEntitlement: null },
      { value: '', isSecret: false, requiredEntitlement: '' },
    );
    expect(res).toEqual({ ok: false, errorKey: 'secretDowngradeRequiresValue' });
  });

  it('allows toggling isSecret from true -> false when a replacement value is provided', () => {
    const res = buildVariablePatchPayload(
      { value: '••••••••', isSecret: true, requiredEntitlement: null },
      { value: 'new-plaintext', isSecret: false, requiredEntitlement: '' },
    );
    expect(res).toEqual({
      ok: true,
      payload: { value: 'new-plaintext', isSecret: false },
    });
  });

  it('rejects unchanged edits so empty {} PATCH is never sent', () => {
    const res = buildVariablePatchPayload(
      { value: 'https://api.example.com', isSecret: false, requiredEntitlement: 'pro' },
      { value: 'https://api.example.com', isSecret: false, requiredEntitlement: 'pro' },
    );
    expect(res).toEqual({ ok: false, errorKey: 'noChanges' });
  });
});

describe('parseCustomHeadersJson (M4-B02)', () => {
  it('returns undefined when blank', () => {
    expect(parseCustomHeadersJson('   ')).toEqual({ ok: true, headers: undefined });
  });

  it('parses valid Record<string, string> JSON objects', () => {
    expect(parseCustomHeadersJson('{"Authorization":"Bearer tok","X-Env":"prod"}')).toEqual({
      ok: true,
      headers: { Authorization: 'Bearer tok', 'X-Env': 'prod' },
    });
    expect(parseCustomHeadersJson('{}')).toEqual({ ok: true, headers: {} });
  });

  it('rejects malformed JSON, arrays, primitives, and non-string values cleanly', () => {
    expect(parseCustomHeadersJson('{bad')).toEqual({ ok: false, error: 'invalid_json' });
    expect(parseCustomHeadersJson('["a","b"]')).toEqual({ ok: false, error: 'must_be_object' });
    expect(parseCustomHeadersJson('null')).toEqual({ ok: false, error: 'must_be_object' });
    expect(parseCustomHeadersJson('{"X-Num": 123}')).toEqual({
      ok: false,
      error: 'invalid_entry',
    });
    expect(parseCustomHeadersJson(`{"X-Big":"${'a'.repeat(1025)}"}`)).toEqual({
      ok: false,
      error: 'invalid_entry',
    });
  });
});

describe('buildPolicyPatchPayload (M4-B03)', () => {
  it('strips immutable productId and model while keeping all policy knobs and entitlementIds', () => {
    const patch = buildPolicyPatchPayload({
      productId: 'prod-1',
      model: 'SUBSCRIPTION',
      name: 'Updated Plan',
      maxProcesses: 4,
      maxCores: 16,
      maxMemoryBytes: 8589934592,
      maxDiskBytes: 107374182400,
      offlineCertTtlSeconds: 86400,
      offlineResponseTtlSeconds: 3600,
      entitlementIds: ['ent-1', 'ent-2'],
    });
    expect(patch).not.toHaveProperty('productId');
    expect(patch).not.toHaveProperty('model');
    expect(patch.name).toBe('Updated Plan');
    expect(patch.maxProcesses).toBe(4);
    expect(patch.maxMemoryBytes).toBe(8589934592);
    expect(patch.entitlementIds).toEqual(['ent-1', 'ent-2']);
  });
});

describe('resolveOfflineCertIncludeSecrets (M4-B05)', () => {
  it('returns false whenever algorithm is base64+ed25519 even if previously checked', () => {
    expect(resolveOfflineCertIncludeSecrets('base64+ed25519', true, 'super_admin')).toBe(false);
    expect(resolveOfflineCertIncludeSecrets('base64+ed25519', true, 'admin')).toBe(false);
  });

  it('returns true only for aes-256-gcm+ed25519 + checked + admin/super_admin', () => {
    expect(resolveOfflineCertIncludeSecrets('aes-256-gcm+ed25519', true, 'super_admin')).toBe(true);
    expect(resolveOfflineCertIncludeSecrets('aes-256-gcm+ed25519', true, 'admin')).toBe(true);
    expect(resolveOfflineCertIncludeSecrets('aes-256-gcm+ed25519', false, 'admin')).toBe(false);
    expect(resolveOfflineCertIncludeSecrets('aes-256-gcm+ed25519', true, 'reseller')).toBe(false);
  });
});

describe('resolveSecurityTab (M4-B10) & SSE rotation helper (M4-B06)', () => {
  it('falls back to anomalies when support requests ?tab=audit', () => {
    expect(resolveSecurityTab('audit', false)).toBe('anomalies');
    expect(resolveSecurityTab('unknown', false)).toBe('anomalies');
    expect(resolveSecurityTab('blacklists', false)).toBe('blacklists');
    expect(resolveSecurityTab('audit', true)).toBe('audit');
    expect(resolveSecurityTab(null, true)).toBe('audit');
  });

  it('recognizes expected TOTP enable rotation SSE disconnects', () => {
    expect(isExpectedTotpRotationDisconnect('Two-factor authentication enabled')).toBe(true);
    expect(isExpectedTotpRotationDisconnect('TOTP rotation complete')).toBe(true);
    expect(isExpectedTotpRotationDisconnect('Session revoked by administrator')).toBe(false);
  });

  it('recognizes only exact server logout SSE disconnect without suppressing custom SOC kick reasons', () => {
    expect(isExpectedLogoutDisconnect('Admin logged out')).toBe(true);
    expect(isExpectedLogoutDisconnect('  admin logged out  ')).toBe(true);
    expect(isExpectedLogoutDisconnect('Force logged out by SOC')).toBe(false);
    expect(isExpectedLogoutDisconnect('User logged out by incident response')).toBe(false);
    expect(isExpectedLogoutDisconnect('User loggedout cleanly')).toBe(false);
    expect(isExpectedLogoutDisconnect('Session revoked by administrator')).toBe(false);
  });
});

describe('translateDomainStatus (M4-B08)', () => {
  const tEn = (k: TranslationKey) => en[k];
  const tTr = (k: TranslationKey) => tr[k];

  it('translates known statuses and severities into EN and TR accurately', () => {
    expect(translateDomainStatus('active', tEn)).toBe('Active');
    expect(translateDomainStatus('active', tTr)).toBe('Aktif');
    expect(translateDomainStatus('suspended', tTr)).toBe('Askıda');
    expect(translateDomainStatus('revoked', tTr)).toBe('İptal Edildi');
    expect(translateDomainStatus('banned', tTr)).toBe('Engellendi');
    expect(translateDomainStatus('critical', tTr)).toBe('Kritik');
    expect(translateDomainStatus('dead_letter', tTr)).toBe('Teslim Edilemedi');
    expect(translateDomainStatus('CUSTOM_VALUE', tTr)).toBe('CUSTOM_VALUE');
    expect(translateDomainStatus(null, tTr)).toBe('—');
  });
});
