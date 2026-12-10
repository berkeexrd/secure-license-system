import {
  canonicalizeJsonBuffer,
  type SigningKeyService,
  stripUndefined,
} from '@sls/core';
import { z } from 'zod';

export const PROTOCOL_VERSION = 2;
export const MAX_INCOMING_FRAME_BYTES = 65_536; // 64 KiB
export const MAX_OUTGOING_FRAME_BYTES = 524_288; // 512 KiB

export type ClientFrameType =
  | 'AUTH_REQUEST'
  | 'HEARTBEAT'
  | 'GET_VARIABLE'
  | 'DOWNLOAD_REQUEST'
  | 'OFFLINE_LEASE_REQUEST'
  | 'DEACTIVATE'
  | 'LOGOUT';

export type ServerFrameType =
  | 'SERVER_HELLO'
  | 'AUTH_RESPONSE'
  | 'HEARTBEAT_RESPONSE'
  | 'VARIABLE_RESPONSE'
  | 'DOWNLOAD_META'
  | 'DOWNLOAD_CHUNK'
  | 'DOWNLOAD_COMPLETE'
  | 'OFFLINE_LEASE_RESPONSE'
  | 'DEACTIVATE_RESPONSE'
  | 'LOGOUT_RESPONSE'
  | 'SESSION_REVOKED'
  | 'ERROR';

export interface ClientFrame {
  type: ClientFrameType;
  seq: number;
  timestamp: number;
  nonce: string;
  payload: Record<string, unknown>;
}

export interface SignedServerFrame {
  type: ServerFrameType;
  server_time: number;
  nonce: string;
  kid: string;
  payload: Record<string, unknown>;
  signature: string;
}

const B64URL_NONCE_REGEX = /^[A-Za-z0-9_-]{22,86}$/;

export const clientFrameSchema = z.object({
  type: z.enum([
    'AUTH_REQUEST',
    'HEARTBEAT',
    'GET_VARIABLE',
    'DOWNLOAD_REQUEST',
    'OFFLINE_LEASE_REQUEST',
    'DEACTIVATE',
    'LOGOUT',
  ]),
  seq: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
  timestamp: z.number().finite(),
  nonce: z.string().min(22).max(86),
  payload: z.record(z.string(), z.unknown()).default({}),
});

/**
 * Decodes and validates a Protocol v2 client base64url nonce (16..64 raw bytes).
 */
export function decodeProtocolNonce(nonce: string): Buffer | null {
  if (typeof nonce !== 'string' || !B64URL_NONCE_REGEX.test(nonce)) {
    return null;
  }
  const raw = Buffer.from(nonce, 'base64url');
  if (raw.byteLength < 16 || raw.byteLength > 64) {
    return null;
  }
  // Reject non-canonical base64url encodings
  if (raw.toString('base64url') !== nonce) {
    return null;
  }
  return raw;
}

/**
 * Constructs and signs a Protocol v2 server frame with Ed25519 over
 * RFC 8785 canonical JSON of the unsigned frame (with undefined stripped).
 */
export function buildSignedServerFrame(
  signingKeys: SigningKeyService,
  input: {
    type: ServerFrameType;
    nonce: string;
    payload: Record<string, unknown>;
    serverTimeMs?: number;
    preferredKid?: string | null;
  },
): SignedServerFrame {
  const serverTime = input.serverTimeMs ?? Date.now();
  const activeKey = signingKeys.getActiveSigningKey(input.preferredKid);

  const unsigned = stripUndefined({
    type: input.type,
    server_time: serverTime,
    nonce: input.nonce,
    kid: activeKey.kid,
    payload: input.payload,
  }) as Omit<SignedServerFrame, 'signature'>;

  const canonicalBuf = canonicalizeJsonBuffer(unsigned);
  const { signatureB64 } = signingKeys.signBuffer(canonicalBuf, activeKey.kid);

  return {
    ...unsigned,
    signature: signatureB64,
  };
}
