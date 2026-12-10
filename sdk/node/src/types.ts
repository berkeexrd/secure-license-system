import type crypto from 'node:crypto';
import type { ClockGuard } from './clock-guard.js';

export type PublicKeyInput = string | Buffer | crypto.KeyObject | JwksDocument;

export interface Ed25519Jwk {
  kty: 'OKP';
  crv: 'Ed25519';
  use?: 'sig';
  alg?: 'EdDSA';
  kid: string;
  x: string;
  status?: 'active' | 'retiring' | 'revoked';
  not_before?: string | null;
  expires_at?: string | null;
}

export interface JwksDocument {
  keys: Ed25519Jwk[];
}

export interface SignedCrlDocument {
  productId: string;
  epoch: number;
  generatedAt: string;
  nextUpdate: string;
  revokedLicenseIds: string[];
  kid: string;
  signature: string;
}

export type HwidComponentType =
  | 'cpu_id'
  | 'motherboard'
  | 'disk'
  | 'os_machine_id'
  | 'mac'
  | 'custom';

export interface MachineComponentInput {
  type: HwidComponentType;
  value: string;
}

export interface CollectedHwid {
  fingerprint: string;
  components: Array<MachineComponentInput & { hash: string }>;
  cores: number;
  memoryBytes: number;
  diskBytes: number;
  platform: string;
  osInfo: string;
  machineName: string;
  isVm: boolean;
}

export interface WrappedX25519Payload {
  alg: 'x25519+hkdf-sha256+aes-256-gcm';
  serverX25519Pub: string;
  serverNonce: string;
  clientNonce: string;
  aad: string;
  iv: string;
  authTag: string;
  ciphertext: string;
}

export interface ClientEnvelope<T = unknown> {
  success: boolean;
  valid: boolean;
  code: string;
  message: string;
  serverTime: number;
  nonce: string;
  data: T;
}

export interface VerifiedHttpResponse<T = unknown> {
  status: number;
  headers: Record<string, string>;
  kid: string;
  serverTime: number;
  rfc9421Verified: boolean;
  body: ClientEnvelope<T>;
  success: boolean;
  valid: boolean;
  code: string;
  message: string;
  nonce: string;
  data: T;
}

export interface ChallengeData {
  challenge: string;
  nonce: string;
  expiresAt: string;
  ttlSeconds: number;
}

export interface EffectiveEntitlement {
  id?: string;
  slug: string;
  name?: string;
  active: boolean;
  expiresAt?: string | null;
  maxUses?: number | null;
  uses?: number;
}

export interface SanitizedLicense {
  id: string;
  productId: string;
  policyId: string;
  keyPrefix: string;
  keyLast4: string;
  keyMasked: string;
  status: string;
  model?: string;
  protected: boolean;
  uses: number;
  maxUses: number | null;
  maxMachines: number | null;
  hwidResetsUsed: number;
  maxHwidResets: number | null;
  lastHwidResetAt: string | null;
  startsAt: string | null;
  expiresAt: string | null;
  firstValidatedAt: string | null;
  firstActivatedAt: string | null;
  metadata: Record<string, unknown> | null;
}

export interface SanitizedMachine {
  id: string;
  name: string | null;
  platform: string | null;
  osInfo: string | null;
  status: string;
  cores: number | null;
  memoryBytes: number | null;
  diskBytes: number | null;
  isVm: boolean;
  activatedAt: string;
  lastSeenAt: string;
  lastHeartbeatAt: string | null;
  deactivatedAt: string | null;
  meta: Record<string, unknown> | null;
}

export interface ValidateRequest {
  product?: string;
  licenseKey: string;
  fingerprint?: string;
  components?: MachineComponentInput[];
  clientVersion?: string;
  binarySha256?: string;
  isVm?: boolean;
  entitlements?: string[];
  conditions?: Record<string, unknown>;
  incrementUsage?: number;
  featureUsage?: Record<string, number>;
  cores?: number;
  memoryBytes?: number;
  diskBytes?: number;
  instanceId?: string;
  requireHeartbeatActive?: boolean;
  challengeNonce?: string;
}

export interface ValidateResponseData {
  license: SanitizedLicense;
  entitlements: EffectiveEntitlement[];
  machine: SanitizedMachine | null;
  driftDetected: boolean;
  epoch: number;
}

export interface ActivateRequest {
  product?: string;
  licenseKey: string;
  fingerprint: string;
  components?: MachineComponentInput[];
  clientVersion?: string;
  binarySha256?: string;
  isVm?: boolean;
  entitlements?: string[];
  machineName?: string;
  platform?: string;
  osInfo?: string;
  cores?: number;
  memoryBytes?: number;
  diskBytes?: number;
  instanceId?: string;
  conditions?: Record<string, unknown>;
  meta?: Record<string, unknown>;
  encryptVariables?: boolean;
  challengeNonce?: string;
}

export interface ActivateResponseData {
  leaseToken: string;
  leaseId: string;
  expiresAt: string;
  heartbeatIntervalSeconds: number;
  leaseTtlSeconds: number;
  machine: SanitizedMachine;
  license: SanitizedLicense;
  entitlements: EffectiveEntitlement[];
  variables?: Record<string, unknown>;
  encryptedVariables?: WrappedX25519Payload;
  overage: boolean;
  driftDetected: boolean;
  epoch: number;
}

export interface DeactivateRequest {
  leaseToken?: string;
  product?: string;
  licenseKey?: string;
  fingerprint?: string;
  machineId?: string;
  reason?: string;
}

export interface HeartbeatRequest {
  leaseToken: string;
  rotateToken?: boolean;
  clientVersion?: string;
  seq?: number;
}

export interface HeartbeatResponseData {
  leaseId: string;
  expiresAt: string;
  leaseToken?: string;
  resurrected: boolean;
  entitlements: EffectiveEntitlement[];
  variables: Record<string, unknown>;
  epoch: number;
}

export interface BorrowRequest {
  leaseToken: string;
  durationSeconds: number;
  alg?: OfflineCertAlg;
  licenseKey?: string;
  fingerprint?: string;
}

export interface BorrowResponseData {
  leaseId: string;
  expiresAt: string;
  borrowCertPem: string;
}

export interface RegisterRequest {
  product?: string;
  licenseKey: string;
  username: string;
  email: string;
  password: string;
  fingerprint?: string;
  components?: MachineComponentInput[];
  clientVersion?: string;
  binarySha256?: string;
  isVm?: boolean;
  machineName?: string;
  platform?: string;
  osInfo?: string;
}

export interface LoginRequest {
  product?: string;
  username: string;
  password: string;
  fingerprint: string;
  licenseId?: string;
  components?: MachineComponentInput[];
  clientVersion?: string;
  binarySha256?: string;
  isVm?: boolean;
  machineName?: string;
  platform?: string;
  osInfo?: string;
  cores?: number;
  memoryBytes?: number;
  diskBytes?: number;
  instanceId?: string;
  conditions?: Record<string, unknown>;
  meta?: Record<string, unknown>;
  encryptVariables?: boolean;
}

export interface LoginResponseData {
  leaseToken: string;
  leaseId: string;
  expiresAt: string;
  heartbeatIntervalSeconds: number;
  user: {
    id: string;
    username: string;
    email: string;
    role: string;
  };
  license: SanitizedLicense;
  machine: SanitizedMachine;
  entitlements: EffectiveEntitlement[];
  variables?: Record<string, unknown>;
  encryptedVariables?: WrappedX25519Payload;
  epoch: number;
}

export interface UpgradeRequest {
  product?: string;
  licenseKey: string;
  leaseToken?: string;
  username?: string;
  password?: string;
}

export interface GetVariablesRequest {
  leaseToken: string;
  keys?: string[];
  encrypt?: boolean;
}

export interface VariablesResponseData {
  encrypted: boolean;
  variables?: Record<string, unknown>;
  encryptedPayload?: WrappedX25519Payload;
}

export interface DownloadTicketData {
  ticket: string;
  expiresAt: string;
  fileid: string;
  filename: string;
  fileSize: number;
  sha256Hash: string;
  downloadUrl: string;
}

export interface DownloadFileResult {
  status: number;
  outputPath: string;
  bytesWritten: number;
  sha256: string;
  serverSha256: string | null;
  contentType: string | null;
  contentRange: string | null;
}

export interface OfflineActivationReqPayload {
  product: string;
  licenseKey: string;
  fingerprint: string;
  nonce: string;
  timestamp: number;
  components?: MachineComponentInput[];
  clientVersion?: string;
  binarySha256?: string;
  isVm?: boolean;
  machineName?: string;
  platform?: string;
  osInfo?: string;
  cores?: number;
  memoryBytes?: number;
  diskBytes?: number;
  alg?: OfflineCertAlg;
  ttlSeconds?: number;
  consumableHours?: number;
}

export interface OfflineActivateResponseData {
  certPem: string;
  kid: string;
  consumableUntil: string;
  expiresAt: string | null;
  machine: SanitizedMachine;
}

export type OfflineCertDomain = 'license' | 'machine' | 'borrow' | 'refresh';
export type OfflineCertAlg = 'aes-256-gcm+ed25519' | 'base64+ed25519';

export interface OfflineCertPayload {
  schema: 1;
  type: OfflineCertDomain;
  issued_at: number;
  expires_at: number | string | null;
  cert_ttl_expires_at: number | null;
  consumable_until?: number | null;
  refresh_seq?: number;
  revocation_epoch: number;
  license_id: string;
  product_id: string;
  policy_id: string;
  license_type: string;
  entitlements: string[];
  variables: Record<string, unknown>;
  machine_fingerprint: string | null;
  max_uses: number | null;
  nonce: string;
}

export interface VerifyOfflineCertOptions {
  publicKey?: PublicKeyInput;
  publicKeyB64Url?: string;
  jwks?: JwksDocument;
  expectedDomain?: OfflineCertDomain | 'auto';
  domain?: OfflineCertDomain | 'auto';
  licenseKey?: string;
  fingerprint?: string;
  nowMs?: number;
  clockSkewMs?: number;
  lastSeenUtcMs?: number | null;
  minRevocationEpoch?: number;
  lastRefreshSeq?: number;
  clockGuard?: ClockGuard;
  crl?: SignedCrlDocument;
}

export interface VerifyOfflineCertObjectInput extends VerifyOfflineCertOptions {
  pem?: string;
  cert?: string;
  pemText?: string;
  certificate?: string;
}

export interface VerifyOfflineCertResult {
  valid: boolean;
  domain?: OfflineCertDomain;
  alg?: OfflineCertAlg;
  kid?: string;
  payload?: OfflineCertPayload;
  reason?: string;
  code?: string;
}

export interface LicenseHttpClientOptions {
  baseUrl?: string;
  serverUrl?: string;
  product?: string;
  productSlug?: string;
  publicKey?: PublicKeyInput;
  publicKeyB64Url?: string;
  jwks?: JwksDocument;
  autoFetchJwks?: boolean;
  jwksRefreshCooldownMs?: number;
  clockSkewMs?: number;
  clockGuard?: ClockGuard;
  clockStatePath?: string;
  requestRfc9421?: boolean;
  timeoutMs?: number;
  fetchImpl?: typeof globalThis.fetch;
}

export interface LicenseTlsClientOptions {
  host: string;
  port: number;
  publicKey?: PublicKeyInput;
  jwks?: JwksDocument;
  ca?: string | Buffer | Array<string | Buffer>;
  pinSpkiSha256?: string;
  servername?: string;
  tls13Only?: boolean;
  connectTimeoutMs?: number;
  ioTimeoutMs?: number;
  clockSkewMs?: number;
  clockGuard?: ClockGuard;
}

export interface TlsAuthRequestOptions {
  product: string;
  fingerprint: string;
  licenseKey?: string;
  username?: string;
  password?: string;
  components?: MachineComponentInput[];
  clientVersion?: string;
  binarySha256?: string;
  isVm?: boolean;
  machineName?: string;
  platform?: string;
  osInfo?: string;
  cores?: number;
  memoryBytes?: number;
  diskBytes?: number;
  instanceId?: string;
  conditions?: Record<string, unknown>;
  meta?: Record<string, unknown>;
}

export interface TlsAuthResponsePayload {
  valid: boolean;
  code: string;
  message: string;
  lease_id?: string;
  lease_token?: string;
  license_id?: string;
  product_id?: string;
  machine_id?: string;
  expires_at?: string;
  heartbeat_interval_seconds?: number;
  lease_ttl_seconds?: number;
  entitlements?: string[];
  variables?: Record<string, unknown>;
  epoch?: number;
  session_encrypted?: boolean;
}

export interface TlsDownloadResult {
  fileid: string;
  filename: string;
  outputPath: string;
  sha256: string;
  totalBytes: number;
  totalChunks: number;
}
