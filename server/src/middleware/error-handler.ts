import type { FastifyError, FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { CoreError, CryptoError, PathTraversalError, SsrfError } from '@sls/core';
import { ZodError } from 'zod';
import type { ServerContext } from '../types.js';
import {
  clientEnvelope,
  errorEnvelope,
  isSignedApiPath,
  sanitizeResponseNonce,
} from './envelope.js';

const CLIENT_INPUT_CRYPTO_CODES = new Set([
  'INVALID_PUBLIC_KEY',
  'WEAK_SHARED_SECRET',
  'INVALID_NONCE',
  'INVALID_OFFLINE_CERT',
  'INVALID_CERT_SIGNATURE',
  'INVALID_SIGNATURE',
  'INVALID_WEBHOOK_SECRET',
  'DECRYPTION_FAILED',
]);

export class HttpServerError extends Error {
  readonly code: string;
  readonly httpStatus: number;
  readonly details?: Record<string, unknown>;

  constructor(
    code: string,
    message: string,
    httpStatus = 400,
    details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = 'HttpServerError';
    this.code = code;
    this.httpStatus = httpStatus;
    this.details = details;
  }
}

function mapError(err: unknown, signedPath: boolean): {
  statusCode: number;
  code: string;
  message: string;
  details?: unknown;
  isInternal: boolean;
} {
  if (err instanceof ZodError) {
    return {
      statusCode: 400,
      code: signedPath ? 'MALFORMED_REQUEST' : 'VALIDATION_ERROR',
      message: 'Request payload failed validation',
      details: err.issues.map((i) => ({
        path: i.path.join('.'),
        message: i.message,
      })),
      isInternal: false,
    };
  }

  if (err instanceof PathTraversalError) {
    return {
      statusCode: 400,
      code: signedPath ? 'MALFORMED_REQUEST' : 'PATH_TRAVERSAL',
      message: 'Invalid path or filename',
      isInternal: false,
    };
  }

  if (err instanceof HttpServerError) {
    const isInternal = err.httpStatus >= 500;
    if (isInternal) {
      if (
        err.httpStatus === 503 &&
        (err.code === 'KILL_SWITCH_ACTIVE' || err.code === 'MAINTENANCE_MODE')
      ) {
        return {
          statusCode: 503,
          code: err.code,
          message: err.message,
          isInternal: false,
        };
      }
      if (err.code === 'WEBHOOK_NETWORK_ERROR') {
        return {
          statusCode: err.httpStatus,
          code: err.code,
          message: 'Proxy target unreachable',
          isInternal: true,
        };
      }
      if (err.code === 'WEBHOOK_TIMEOUT') {
        return {
          statusCode: err.httpStatus,
          code: err.code,
          message: 'Upstream request timed out',
          isInternal: true,
        };
      }
      return {
        statusCode: err.httpStatus,
        code: 'INTERNAL_ERROR',
        message: 'Internal server error',
        isInternal: true,
      };
    }
    return {
      statusCode: err.httpStatus,
      code: err.code,
      message: err.message,
      details: err.details,
      isInternal: false,
    };
  }

  if (err instanceof CoreError) {
    const isInternal = err.httpStatus >= 500;
    if (isInternal) {
      const codeStr: string = err.code;
      if (
        err.httpStatus === 503 &&
        (codeStr === 'KILL_SWITCH_ACTIVE' || codeStr === 'MAINTENANCE_MODE')
      ) {
        return {
          statusCode: 503,
          code: codeStr,
          message: err.message,
          isInternal: false,
        };
      }
      return {
        statusCode: err.httpStatus,
        code: 'INTERNAL_ERROR',
        message: 'Internal server error',
        isInternal: true,
      };
    }
    return {
      statusCode: err.httpStatus,
      code: err.code,
      message: err.message,
      details: err.details,
      isInternal: false,
    };
  }

  if (err instanceof SsrfError) {
    return {
      statusCode: 403,
      code: 'SSRF_BLOCKED',
      message: err.message,
      isInternal: false,
    };
  }

  if (err instanceof CryptoError) {
    if (CLIENT_INPUT_CRYPTO_CODES.has(err.code)) {
      return {
        statusCode: 400,
        code: signedPath ? 'MALFORMED_REQUEST' : err.code,
        message: err.message,
        isInternal: false,
      };
    }
    return {
      statusCode: 500,
      code: 'INTERNAL_ERROR',
      message: 'Internal cryptographic error',
      isInternal: true,
    };
  }

  const fastifyErr = err as Partial<FastifyError> | undefined;
  if (fastifyErr && typeof fastifyErr === 'object') {
    const fCode = fastifyErr.code ?? '';
    const fStatus = typeof fastifyErr.statusCode === 'number' ? fastifyErr.statusCode : 500;

    if (
      fCode === 'FST_ERR_CTP_BODY_TOO_LARGE' ||
      fCode === 'FST_REQ_FILE_TOO_LARGE' ||
      fCode === 'FST_PARTS_LIMIT' ||
      fCode === 'FST_FILES_LIMIT' ||
      fStatus === 413
    ) {
      return {
        statusCode: 413,
        code: 'PAYLOAD_TOO_LARGE',
        message: 'Request payload exceeds maximum allowed size',
        isInternal: false,
      };
    }

    if (
      fCode === 'FST_ERR_CTP_INVALID_JSON_BODY' ||
      fCode === 'FST_ERR_CTP_EMPTY_JSON_BODY' ||
      fCode === 'FST_ERR_CTP_INVALID_CONTENT_LENGTH' ||
      fastifyErr.validation
    ) {
      return {
        statusCode: 400,
        code: signedPath ? 'MALFORMED_REQUEST' : 'VALIDATION_ERROR',
        message: 'Malformed request body or parameters',
        isInternal: false,
      };
    }

    if (fCode === 'FST_ERR_CTP_INVALID_MEDIA_TYPE' || fStatus === 415) {
      return {
        statusCode: 415,
        code: 'UNSUPPORTED_MEDIA_TYPE',
        message: 'Unsupported Content-Type header',
        isInternal: false,
      };
    }

    if (fStatus >= 400 && fStatus < 500) {
      return {
        statusCode: fStatus,
        code: signedPath && fStatus === 400 ? 'MALFORMED_REQUEST' : 'REQUEST_ERROR',
        message:
          typeof fastifyErr.message === 'string' && fastifyErr.message.length <= 200
            ? fastifyErr.message
            : 'Request error',
        isInternal: false,
      };
    }
  }

  return {
    statusCode: 500,
    code: 'INTERNAL_ERROR',
    message: 'Internal server error',
    isInternal: true,
  };
}

export function registerGlobalErrorHandler(
  app: FastifyInstance,
  ctx: ServerContext,
): void {
  app.setErrorHandler((err: FastifyError, request: FastifyRequest, reply: FastifyReply) => {
    const signedPath = isSignedApiPath(request.url);
    const mapped = mapError(err, signedPath);

    if (mapped.isInternal) {
      ctx.logger.error(
        {
          err,
          requestId: request.id,
          method: request.method,
          url: request.url,
          statusCode: mapped.statusCode,
        },
        'Unhandled server error',
      );
    } else {
      ctx.logger.debug(
        {
          requestId: request.id,
          method: request.method,
          url: request.url,
          code: mapped.code,
          statusCode: mapped.statusCode,
        },
        'Client request error',
      );
    }

    // Strip binary download/stream headers that may have been queued before an error
    // (e.g., 1-byte AES-256-GCM trailing holdback failure), preserving RFC 9110
    // Content-Range strictly on 416 Range Not Satisfiable responses.
    reply.removeHeader('content-disposition');
    if (mapped.statusCode !== 416) {
      reply.removeHeader('content-range');
    }
    reply.removeHeader('x-content-sha256');
    reply.removeHeader('accept-ranges');
    reply.removeHeader('content-length');
    reply.type('application/json; charset=utf-8');

    if (signedPath) {
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;
      request.slsSkipSigning = false;
      reply.code(mapped.statusCode).send(
        clientEnvelope({
          success: false,
          valid: false,
          code: mapped.code,
          message: mapped.message,
          serverTime: nowMs,
          nonce: sanitizeResponseNonce(request.slsResponseNonce),
          data: null,
        }),
      );
      return;
    }

    reply.code(mapped.statusCode).send(
      errorEnvelope(mapped.code, mapped.message, request.id, mapped.details),
    );
  });
}
