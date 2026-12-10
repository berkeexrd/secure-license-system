export type CoreErrorCode =
  | 'CONFIG_VALIDATION_ERROR'
  | 'VALIDATION_ERROR'
  | 'NOT_FOUND'
  | 'CONFLICT'
  | 'FORBIDDEN'
  | 'UNAUTHORIZED'
  | 'INVALID_STATE_TRANSITION'
  | 'PROTECTED_LICENSE'
  | 'HWID_RESET_COOLDOWN'
  | 'HWID_RESET_LIMIT_EXCEEDED'
  | 'QUOTA_EXCEEDED'
  | 'ENTITLEMENT_MISSING'
  | 'SECRET_SETTING_FORBIDDEN'
  | 'PATH_TRAVERSAL'
  | 'FILE_TYPE_FORBIDDEN'
  | 'FILE_TOO_LARGE'
  | 'RANGE_NOT_SATISFIABLE'
  | 'DOWNLOAD_TICKET_INVALID'
  | 'MIGRATION_CHECKSUM_MISMATCH'
  | 'CRYPTO_ERROR'
  | 'SSRF_BLOCKED'
  | 'KILL_SWITCH_ACTIVE'
  | 'BLACKLISTED'
  | 'RATE_LIMITED'
  | 'INTERNAL_ERROR';

export class CoreError extends Error {
  readonly code: CoreErrorCode;
  readonly httpStatus: number;
  readonly details?: Record<string, unknown>;

  constructor(
    code: CoreErrorCode,
    message: string,
    httpStatus = 400,
    details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = 'CoreError';
    this.code = code;
    this.httpStatus = httpStatus;
    this.details = details;
  }
}

export class ConfigValidationError extends CoreError {
  readonly issues: string[];

  constructor(message: string, issues: string[] = []) {
    super('CONFIG_VALIDATION_ERROR', message, 500, { issues });
    this.name = 'ConfigValidationError';
    this.issues = issues;
  }
}

export class MigrationChecksumMismatchError extends CoreError {
  readonly version: number;
  readonly migrationName: string;
  readonly expected: string;
  readonly actual: string;

  constructor(version: number, name: string, expected: string, actual: string) {
    super(
      'MIGRATION_CHECKSUM_MISMATCH',
      `Migration v${version} (${name}) checksum mismatch: expected ${expected}, got ${actual}`,
      500,
      { version, name, expected, actual },
    );
    this.name = 'MigrationChecksumMismatchError';
    this.version = version;
    this.migrationName = name;
    this.expected = expected;
    this.actual = actual;
  }
}

export class SecretSettingForbiddenError extends CoreError {
  readonly settingKey: string;

  constructor(settingKey: string) {
    super(
      'SECRET_SETTING_FORBIDDEN',
      `Setting key "${settingKey}" is forbidden in system_settings (secrets must be supplied via environment variables)`,
      400,
      { settingKey },
    );
    this.name = 'SecretSettingForbiddenError';
    this.settingKey = settingKey;
  }
}

export class PathTraversalError extends CoreError {
  constructor(message = 'Path escapes vault directory containment') {
    super('PATH_TRAVERSAL', message, 400);
    this.name = 'PathTraversalError';
  }
}
