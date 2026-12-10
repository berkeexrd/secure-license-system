export class SlsSdkError extends Error {
  readonly code: string;

  constructor(code: string, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'SlsSdkError';
    this.code = code;
  }
}

export class SignatureVerificationError extends SlsSdkError {
  readonly reason: string;
  readonly kid?: string;

  constructor(reason: string, message: string, kid?: string, options?: { cause?: unknown }) {
    super('SIGNATURE_VERIFICATION_FAILED', message, options);
    this.name = 'SignatureVerificationError';
    this.reason = reason;
    this.kid = kid;
  }
}

export class ClockRollbackError extends SlsSdkError {
  readonly observedMs: number;
  readonly lastSeenMs: number;

  constructor(message: string, observedMs: number, lastSeenMs: number) {
    super('CLOCK_ROLLBACK_DETECTED', message);
    this.name = 'ClockRollbackError';
    this.observedMs = observedMs;
    this.lastSeenMs = lastSeenMs;
  }
}

export class TlsPinMismatchError extends SlsSdkError {
  readonly expectedPin: string;
  readonly actualPin: string;

  constructor(expectedPin: string, actualPin: string) {
    super(
      'TLS_PIN_MISMATCH',
      `TLS peer SPKI SHA-256 mismatch (expected ${expectedPin}, got ${actualPin})`,
    );
    this.name = 'TlsPinMismatchError';
    this.expectedPin = expectedPin;
    this.actualPin = actualPin;
  }
}

export class SessionRevokedError extends SlsSdkError {
  readonly revokeCode: string;
  readonly reason: string;

  constructor(revokeCode: string, reason: string) {
    super('SESSION_REVOKED', `Session revoked (${revokeCode}): ${reason}`);
    this.name = 'SessionRevokedError';
    this.revokeCode = revokeCode;
    this.reason = reason;
  }
}

export class IntegrityError extends SlsSdkError {
  constructor(code: string, message: string, options?: { cause?: unknown }) {
    super(code, message, options);
    this.name = 'IntegrityError';
  }
}

export class ProtocolError extends SlsSdkError {
  constructor(code: string, message: string, options?: { cause?: unknown }) {
    super(code, message, options);
    this.name = 'ProtocolError';
  }
}

export class ApiError extends SlsSdkError {
  readonly statusCode: number;
  readonly responseCode: string;
  readonly data: unknown;

  constructor(statusCode: number, responseCode: string, message: string, data?: unknown) {
    super(responseCode, message);
    this.name = 'ApiError';
    this.statusCode = statusCode;
    this.responseCode = responseCode;
    this.data = data;
  }
}
