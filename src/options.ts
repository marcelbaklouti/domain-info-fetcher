import { isIP } from 'node:net';
import { DomainInfoError } from './errors.js';
import { SECTIONS, type FetchOptions, type RegistrationSource, type Section } from './types.js';
import { REPOSITORY_URL, VERSION } from './version.js';

export const DEFAULT_DKIM_SELECTORS = [
  'default',
  'google',
  'selector1',
  'selector2',
  'k1',
  'k2',
  's1',
  's2',
  'dkim',
  'mail',
  'fm1',
  'protonmail',
] as const;

export interface ResolvedOptions {
  sections: ReadonlySet<Section>;
  timeout: number;
  retries: number;
  retryDelay: number;
  signal: AbortSignal | undefined;
  headers: Record<string, string>;
  baseHeaders: Record<string, string>;
  followRedirects: boolean;
  maxRedirects: number;
  dnsServers: readonly string[] | undefined;
  resolveTo: string | undefined;
  additionalCertificateAuthorities: readonly string[];
  httpsPort: number;
  httpPort: number;
  probeProtocols: boolean;
  probePostQuantum: boolean;
  dkimSelectors: readonly string[];
  registrationSource: RegistrationSource;
  rdapBaseUrl: string | undefined;
  whoisServer: string | undefined;
  cache: boolean;
  cacheTtl: number;
  includeRaw: boolean;
  now: Date;
}

function requireInteger(name: string, value: number, minimum: number, maximum: number): number {
  if (!Number.isInteger(value) || value < minimum || value > maximum) {
    throw new DomainInfoError(
      'INVALID_OPTION',
      `Option "${name}" must be an integer between ${minimum} and ${maximum}`
    );
  }
  return value;
}

function resolveSections(sections: readonly Section[] | undefined): ReadonlySet<Section> {
  if (sections === undefined) {
    return new Set(SECTIONS);
  }
  for (const section of sections) {
    if (!SECTIONS.includes(section)) {
      throw new DomainInfoError(
        'INVALID_OPTION',
        `Unknown section "${section}". Valid sections: ${SECTIONS.join(', ')}`
      );
    }
  }
  if (sections.length === 0) {
    throw new DomainInfoError('INVALID_OPTION', 'Option "sections" must not be empty');
  }
  return new Set(sections);
}

export function resolveOptions(options: FetchOptions = {}): ResolvedOptions {
  if (options.resolveTo !== undefined && isIP(options.resolveTo) === 0) {
    throw new DomainInfoError('INVALID_OPTION', 'Option "resolveTo" must be an IP address');
  }
  const registrationSource = options.registrationSource ?? 'auto';
  if (!['auto', 'rdap', 'whois'].includes(registrationSource)) {
    throw new DomainInfoError(
      'INVALID_OPTION',
      'Option "registrationSource" must be auto, rdap or whois'
    );
  }
  const userAgent = options.userAgent ?? `domain-info-fetcher/${VERSION} (+${REPOSITORY_URL})`;
  return {
    sections: resolveSections(options.sections),
    timeout: requireInteger('timeout', options.timeout ?? 10000, 1, 600000),
    retries: requireInteger('retries', options.retries ?? 1, 0, 10),
    retryDelay: requireInteger('retryDelay', options.retryDelay ?? 300, 0, 60000),
    signal: options.signal,
    headers: { 'user-agent': userAgent, accept: '*/*', ...options.headers },
    baseHeaders: { 'user-agent': userAgent, accept: '*/*' },
    followRedirects: options.followRedirects ?? true,
    maxRedirects: requireInteger('maxRedirects', options.maxRedirects ?? 5, 0, 20),
    dnsServers: options.dnsServers,
    resolveTo: options.resolveTo,
    additionalCertificateAuthorities:
      options.ca === undefined ? [] : typeof options.ca === 'string' ? [options.ca] : options.ca,
    httpsPort: requireInteger('ports.https', options.ports?.https ?? 443, 1, 65535),
    httpPort: requireInteger('ports.http', options.ports?.http ?? 80, 1, 65535),
    probeProtocols: options.probeProtocols ?? true,
    probePostQuantum: options.probePostQuantum ?? true,
    dkimSelectors: options.dkimSelectors ?? DEFAULT_DKIM_SELECTORS,
    registrationSource,
    rdapBaseUrl: options.rdapBaseUrl,
    whoisServer: options.whoisServer,
    cache: options.cache ?? true,
    cacheTtl: requireInteger('cacheTtl', options.cacheTtl ?? 3600000, 0, 604800000),
    includeRaw: options.includeRaw ?? false,
    now: options.now ?? new Date(),
  };
}
