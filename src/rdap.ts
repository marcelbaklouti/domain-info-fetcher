import { combineSignals } from './async.js';
import { TtlCache } from './cache.js';
import { daysBetween } from './certificate.js';
import { DomainInfoError, toDomainInfoError } from './errors.js';
import type { ResolvedOptions } from './options.js';
import type { DomainName, RegistrationInfo } from './types.js';

const RDAP_BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json';
const BOOTSTRAP_TIME_TO_LIVE = 86400000;
const MAXIMUM_RESPONSE_BYTES = 2097152;

const bootstrapCache = new TtlCache<Map<string, string>>(1);

interface RdapEvent {
  eventAction?: unknown;
  eventDate?: unknown;
}

interface RdapEntity {
  roles?: unknown;
  vcardArray?: unknown;
  publicIds?: unknown;
  entities?: unknown;
  links?: unknown;
}

type JsonObject = Record<string, unknown>;

function isJsonObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function asString(value: unknown): string | null {
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : null;
}

async function fetchJson(url: string, options: ResolvedOptions): Promise<unknown> {
  const response = await fetch(url, {
    headers: {
      accept: 'application/rdap+json, application/json',
      'user-agent': options.headers['user-agent'] ?? 'domain-info-fetcher',
    },
    redirect: 'follow',
    signal: combineSignals(options.signal, options.timeout),
  });
  if (response.status === 404) {
    await response.body?.cancel();
    throw new DomainInfoError('NOT_FOUND', `RDAP server has no record at ${url}`);
  }
  if (!response.ok) {
    await response.body?.cancel();
    throw new DomainInfoError(
      response.status === 429 ? 'RATE_LIMITED' : 'PROTOCOL_ERROR',
      `RDAP server answered ${response.status} for ${url}`
    );
  }
  const chunks: Uint8Array[] = [];
  let receivedBytes = 0;
  if (response.body !== null) {
    for await (const chunk of response.body as AsyncIterable<Uint8Array>) {
      receivedBytes += chunk.byteLength;
      if (receivedBytes > MAXIMUM_RESPONSE_BYTES) {
        await response.body.cancel().catch(() => undefined);
        throw new DomainInfoError('PROTOCOL_ERROR', `RDAP response from ${url} is too large`);
      }
      chunks.push(chunk);
    }
  }
  const body = Buffer.concat(chunks).toString('utf8');
  try {
    return JSON.parse(body) as unknown;
  } catch (error) {
    throw new DomainInfoError('PROTOCOL_ERROR', `RDAP response from ${url} is not valid JSON`, {
      cause: error,
    });
  }
}

export function parseRdapBootstrap(document: unknown): Map<string, string> {
  const serversByTld = new Map<string, string>();
  if (!isJsonObject(document)) {
    return serversByTld;
  }
  for (const service of asArray(document.services)) {
    const [topLevelDomains, urls] = asArray(service);
    const secureUrl = asArray(urls)
      .map(asString)
      .find((url) => url?.startsWith('https://') === true);
    if (secureUrl === undefined || secureUrl === null) {
      continue;
    }
    for (const topLevelDomain of asArray(topLevelDomains)) {
      const label = asString(topLevelDomain);
      if (label !== null) {
        serversByTld.set(label.toLowerCase(), secureUrl);
      }
    }
  }
  return serversByTld;
}

async function resolveRdapBaseUrl(domain: DomainName, options: ResolvedOptions): Promise<string> {
  if (options.rdapBaseUrl !== undefined) {
    return options.rdapBaseUrl;
  }
  let serversByTld = bootstrapCache.get('bootstrap');
  if (serversByTld === undefined) {
    serversByTld = parseRdapBootstrap(await fetchJson(RDAP_BOOTSTRAP_URL, options));
    if (serversByTld.size === 0) {
      throw new DomainInfoError('PROTOCOL_ERROR', 'The IANA RDAP bootstrap registry is empty');
    }
    bootstrapCache.set('bootstrap', serversByTld, BOOTSTRAP_TIME_TO_LIVE);
  }
  const topLevelDomain = domain.registrableDomain.split('.').at(-1) ?? '';
  const baseUrl = serversByTld.get(domain.publicSuffix) ?? serversByTld.get(topLevelDomain);
  if (baseUrl === undefined) {
    throw new DomainInfoError(
      'UNSUPPORTED',
      `No RDAP service is registered for .${topLevelDomain}`
    );
  }
  return baseUrl;
}

function readVcardProperty(entity: RdapEntity, propertyName: string): unknown[] | null {
  const [, properties] = asArray(entity.vcardArray);
  for (const property of asArray(properties)) {
    const propertyParts = asArray(property);
    if (propertyParts[0] === propertyName) {
      return propertyParts;
    }
  }
  return null;
}

function readVcardText(entity: RdapEntity, propertyName: string): string | null {
  return asString(readVcardProperty(entity, propertyName)?.[3]);
}

function readVcardCountry(entity: RdapEntity): string | null {
  const address = readVcardProperty(entity, 'adr');
  if (address === null) {
    return null;
  }
  const parameters = address[1];
  const countryCode = isJsonObject(parameters) ? asString(parameters.cc) : null;
  return countryCode ?? asString(asArray(address[3])[6]);
}

function findEntities(container: unknown, role: string): RdapEntity[] {
  const matches: RdapEntity[] = [];
  for (const candidate of asArray(isJsonObject(container) ? container.entities : undefined)) {
    if (!isJsonObject(candidate)) {
      continue;
    }
    if (asArray(candidate.roles).includes(role)) {
      matches.push(candidate);
    }
    matches.push(...findEntities(candidate, role));
  }
  return matches;
}

function readEventDate(events: RdapEvent[], action: string): string | null {
  const event = events.find((candidate) => candidate.eventAction === action);
  const dateText = asString(event?.eventDate);
  if (dateText === null) {
    return null;
  }
  const date = new Date(dateText);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

export function parseRdapDomain(
  document: unknown,
  domain: DomainName,
  server: string,
  options: Pick<ResolvedOptions, 'now' | 'includeRaw'>
): RegistrationInfo {
  if (!isJsonObject(document)) {
    throw new DomainInfoError('PROTOCOL_ERROR', 'RDAP response is not a JSON object');
  }
  const events = asArray(document.events).filter(isJsonObject) as RdapEvent[];
  const registrarEntity = findEntities(document, 'registrar')[0];
  const registrantEntity = findEntities(document, 'registrant')[0];
  const abuseEntity = findEntities(document, 'abuse')[0];
  const ianaIdentifier = asArray(registrarEntity?.publicIds)
    .filter(isJsonObject)
    .find((publicId) => asString(publicId.type)?.toLowerCase().includes('iana') === true);
  const registrarLink = asArray(registrarEntity?.links)
    .filter(isJsonObject)
    .find((link) => link.rel === 'about' || link.type === 'text/html');
  const expiresAt = readEventDate(events, 'expiration');
  const secureDns = isJsonObject(document.secureDNS) ? document.secureDNS : null;
  const registrantOrganization =
    registrantEntity === undefined
      ? null
      : (readVcardText(registrantEntity, 'org') ?? readVcardText(registrantEntity, 'fn'));
  const registrantCountry =
    registrantEntity === undefined ? null : readVcardCountry(registrantEntity);
  const registration: RegistrationInfo = {
    source: 'rdap',
    server,
    domain: domain.registrableDomain,
    registrar: registrarEntity === undefined ? null : readVcardText(registrarEntity, 'fn'),
    registrarIanaId: asString(ianaIdentifier?.identifier),
    registrarUrl: asString(registrarLink?.href),
    abuseEmail: abuseEntity === undefined ? null : readVcardText(abuseEntity, 'email'),
    createdAt: readEventDate(events, 'registration'),
    updatedAt: readEventDate(events, 'last changed'),
    expiresAt,
    daysUntilExpiry: expiresAt === null ? null : daysBetween(options.now, new Date(expiresAt)),
    statuses: asArray(document.status)
      .map(asString)
      .filter((status): status is string => status !== null),
    nameServers: asArray(document.nameservers)
      .filter(isJsonObject)
      .map((nameServer) => asString(nameServer.ldhName)?.toLowerCase() ?? null)
      .filter((nameServer): nameServer is string => nameServer !== null)
      .sort(),
    dnssecSigned:
      typeof secureDns?.delegationSigned === 'boolean' ? secureDns.delegationSigned : null,
    registrant:
      registrantOrganization === null && registrantCountry === null
        ? null
        : { organization: registrantOrganization, country: registrantCountry },
  };
  if (options.includeRaw) {
    registration.raw = document;
  }
  return registration;
}

export async function fetchRdapRegistration(
  domain: DomainName,
  options: ResolvedOptions
): Promise<RegistrationInfo> {
  try {
    const baseUrl = await resolveRdapBaseUrl(domain, options);
    const url = new URL(
      `domain/${domain.registrableDomain}`,
      baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`
    );
    const document = await fetchJson(url.href, options);
    return parseRdapDomain(document, domain, url.origin, options);
  } catch (error) {
    throw toDomainInfoError(error, `RDAP lookup for ${domain.registrableDomain} failed`);
  }
}

export function clearRdapBootstrapCache(): void {
  bootstrapCache.clear();
}
