export type DomainInfoErrorCode =
  | 'INVALID_DOMAIN'
  | 'INVALID_OPTION'
  | 'ABORTED'
  | 'TIMEOUT'
  | 'NOT_FOUND'
  | 'CONNECTION_FAILED'
  | 'DNS_FAILED'
  | 'PROTOCOL_ERROR'
  | 'UNSUPPORTED'
  | 'RATE_LIMITED'
  | 'UNKNOWN';

export class DomainInfoError extends Error {
  readonly code: DomainInfoErrorCode;

  constructor(code: DomainInfoErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'DomainInfoError';
    this.code = code;
  }
}

const CONNECTION_ERROR_CODES = new Set([
  'ECONNREFUSED',
  'ECONNRESET',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'EPIPE',
  'EPROTO',
  'EADDRNOTAVAIL',
]);

const DNS_ERROR_CODES = new Set([
  'ENOTFOUND',
  'EAI_AGAIN',
  'ESERVFAIL',
  'EREFUSED',
  'ENODATA',
  'EBADRESP',
  'ECONNREFUSED_DNS',
]);

const TIMEOUT_ERROR_CODES = new Set(['ETIMEDOUT', 'ETIMEOUT', 'ESOCKETTIMEDOUT']);

export function readErrorCode(error: unknown): string | null {
  if (typeof error === 'object' && error !== null && 'code' in error) {
    const { code } = error;
    if (typeof code === 'string') {
      return code;
    }
  }
  return null;
}

export function readErrorMessage(error: unknown): string {
  if (error instanceof Error) {
    return error.message;
  }
  return String(error);
}

export function toDomainInfoError(error: unknown, context: string): DomainInfoError {
  if (error instanceof DomainInfoError) {
    return error;
  }
  const cause = error instanceof Error ? error.cause : undefined;
  const systemCode = readErrorCode(error) ?? readErrorCode(cause);
  const causeMessage = cause instanceof Error ? ` (${cause.message})` : '';
  const message = `${context}: ${readErrorMessage(error)}${causeMessage}`;
  if (error instanceof Error && (error.name === 'AbortError' || systemCode === 'ABORT_ERR')) {
    return new DomainInfoError('ABORTED', message, { cause: error });
  }
  if (error instanceof Error && error.name === 'TimeoutError') {
    return new DomainInfoError('TIMEOUT', message, { cause: error });
  }
  if (systemCode !== null && TIMEOUT_ERROR_CODES.has(systemCode)) {
    return new DomainInfoError('TIMEOUT', message, { cause: error });
  }
  if (systemCode !== null && DNS_ERROR_CODES.has(systemCode)) {
    return new DomainInfoError('DNS_FAILED', message, { cause: error });
  }
  if (systemCode !== null && CONNECTION_ERROR_CODES.has(systemCode)) {
    return new DomainInfoError('CONNECTION_FAILED', message, { cause: error });
  }
  if (systemCode !== null && systemCode.startsWith('ERR_SSL')) {
    return new DomainInfoError('PROTOCOL_ERROR', message, { cause: error });
  }
  return new DomainInfoError('UNKNOWN', message, { cause: error });
}

export function isTransientError(error: unknown): boolean {
  if (error instanceof DomainInfoError) {
    if (error.code === 'TIMEOUT') {
      return true;
    }
    if (error.code === 'CONNECTION_FAILED' || error.code === 'DNS_FAILED') {
      const causeCode = readErrorCode(error.cause);
      return causeCode === null || causeCode !== 'ENOTFOUND';
    }
    return false;
  }
  const systemCode = readErrorCode(error);
  return (
    systemCode !== null &&
    (TIMEOUT_ERROR_CODES.has(systemCode) ||
      systemCode === 'ECONNRESET' ||
      systemCode === 'EAI_AGAIN' ||
      systemCode === 'ESERVFAIL')
  );
}
