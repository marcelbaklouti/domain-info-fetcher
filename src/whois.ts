import * as net from 'node:net';
import { TtlCache } from './cache.js';
import { daysBetween } from './certificate.js';
import { DomainInfoError, toDomainInfoError } from './errors.js';
import type { ResolvedOptions } from './options.js';
import type { DomainName, RegistrationInfo } from './types.js';

const WHOIS_PORT = 43;
const IANA_WHOIS_SERVER = 'whois.iana.org';
const MAXIMUM_RESPONSE_BYTES = 1048576;
const SERVER_DISCOVERY_TIME_TO_LIVE = 86400000;
const HOSTNAME_PATTERN = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

const KNOWN_WHOIS_SERVERS: Record<string, string> = {
  com: 'whois.verisign-grs.com',
  net: 'whois.verisign-grs.com',
  org: 'whois.publicinterestregistry.org',
  info: 'whois.nic.info',
  io: 'whois.nic.io',
  co: 'whois.registry.co',
  app: 'whois.nic.google',
  dev: 'whois.nic.google',
  ai: 'whois.nic.ai',
  de: 'whois.denic.de',
  uk: 'whois.nic.uk',
  fr: 'whois.nic.fr',
  nl: 'whois.domain-registry.nl',
  eu: 'whois.eu',
  ch: 'whois.nic.ch',
  at: 'whois.nic.at',
  it: 'whois.nic.it',
  se: 'whois.iis.se',
  pl: 'whois.dns.pl',
  be: 'whois.dns.be',
  ca: 'whois.cira.ca',
  au: 'whois.auda.org.au',
  jp: 'whois.jprs.jp',
  br: 'whois.registro.br',
  us: 'whois.nic.us',
  me: 'whois.nic.me',
  xyz: 'whois.nic.xyz',
};

const QUERY_TEMPLATES: Record<string, (domain: string) => string> = {
  'whois.verisign-grs.com': (domain) => `domain ${domain}`,
  'whois.denic.de': (domain) => `-T dn,ace ${domain}`,
  'whois.jprs.jp': (domain) => `${domain}/e`,
};

const NOT_FOUND_PATTERNS = [
  /^no match for/im,
  /^not found/im,
  /^no data found/im,
  /^no entries found/im,
  /^domain not found/im,
  /^status:\s*(free|available)/im,
  /^% no such domain/im,
  /^the queried object does not exist/im,
];

const FIELD_ALIASES = {
  registrar: [
    'registrar',
    'registrar name',
    'sponsoring registrar',
    'registration service provider',
  ],
  registrarIanaId: ['registrar iana id'],
  registrarUrl: ['registrar url', 'registrar website'],
  abuseEmail: ['registrar abuse contact email'],
  createdAt: [
    'creation date',
    'created',
    'created on',
    'created date',
    'domain registration date',
    'domain create date',
    'registered on',
    'registered',
    'registration time',
  ],
  updatedAt: [
    'updated date',
    'last modified',
    'last updated',
    'last updated on',
    'domain last updated date',
    'changed',
    'modified',
    'last-update',
  ],
  expiresAt: [
    'registry expiry date',
    'registrar registration expiration date',
    'expiration date',
    'expiry date',
    'domain expiration date',
    'expires',
    'expires on',
    'expire',
    'paid-till',
    'renewal date',
    'expiration time',
  ],
  statuses: ['domain status', 'status'],
  nameServers: ['name server', 'nameserver', 'nserver', 'name servers'],
  registrantOrganization: ['registrant organization', 'registrant organisation', 'registrant'],
  registrantCountry: ['registrant country'],
  dnssec: ['dnssec'],
  referral: ['registrar whois server', 'whois server', 'refer', 'whois'],
} as const;

const serverDiscoveryCache = new TtlCache<string>(500);

interface WhoisTarget {
  host: string;
  port: number;
}

export function parseWhoisServer(server: string): WhoisTarget {
  const match = /^(.+?)(?::(\d{1,5}))?$/.exec(server.trim());
  const host = match?.[1] ?? '';
  const isValidHost = HOSTNAME_PATTERN.test(host) || net.isIP(host) !== 0 || host === 'localhost';
  if (!isValidHost) {
    throw new DomainInfoError('INVALID_OPTION', `Invalid WHOIS server: ${server}`);
  }
  return { host, port: match?.[2] === undefined ? WHOIS_PORT : Number(match[2]) };
}

function queryWhoisServer(
  target: WhoisTarget,
  query: string,
  options: ResolvedOptions
): Promise<string> {
  return new Promise((resolve, reject) => {
    if (options.signal?.aborted === true) {
      reject(new DomainInfoError('ABORTED', 'The operation was aborted'));
      return;
    }
    const socket = net.connect({ host: target.host, port: target.port });
    const chunks: Buffer[] = [];
    let receivedBytes = 0;
    let failure: Error | null = null;
    const onAbort = (): void => {
      socket.destroy(new DomainInfoError('ABORTED', 'The operation was aborted'));
    };
    options.signal?.addEventListener('abort', onAbort, { once: true });
    socket.setTimeout(options.timeout, () => {
      socket.destroy(
        new DomainInfoError(
          'TIMEOUT',
          `WHOIS query to ${target.host} timed out after ${options.timeout} ms`
        )
      );
    });
    socket.once('connect', () => {
      socket.write(`${query}\r\n`);
    });
    socket.on('data', (chunk: Buffer) => {
      receivedBytes += chunk.length;
      if (receivedBytes > MAXIMUM_RESPONSE_BYTES) {
        socket.destroy(
          new DomainInfoError('PROTOCOL_ERROR', `WHOIS response from ${target.host} is too large`)
        );
        return;
      }
      chunks.push(chunk);
    });
    socket.once('error', (error) => {
      failure = error;
    });
    socket.once('close', () => {
      options.signal?.removeEventListener('abort', onAbort);
      if (failure !== null) {
        reject(failure);
        return;
      }
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
  });
}

export function parseWhoisFields(rawText: string): Map<string, string[]> {
  const fields = new Map<string, string[]>();
  for (const line of rawText.split(/\r?\n/)) {
    const trimmedLine = line.trim();
    if (trimmedLine === '' || trimmedLine.startsWith('%') || trimmedLine.startsWith('#')) {
      continue;
    }
    const match = /^([^:]{1,60}?)\s*:\s*(.*)$/.exec(trimmedLine);
    if (match?.[1] === undefined || match[2] === undefined) {
      continue;
    }
    const key = match[1].trim().toLowerCase();
    const value = match[2].trim();
    if (value === '') {
      continue;
    }
    const values = fields.get(key) ?? [];
    values.push(value);
    fields.set(key, values);
  }
  return fields;
}

function firstValue(fields: Map<string, string[]>, aliases: readonly string[]): string | null {
  for (const alias of aliases) {
    const value = fields.get(alias)?.[0];
    if (value !== undefined) {
      return value;
    }
  }
  return null;
}

function allValues(fields: Map<string, string[]>, aliases: readonly string[]): string[] {
  for (const alias of aliases) {
    const values = fields.get(alias);
    if (values !== undefined && values.length > 0) {
      return values;
    }
  }
  return [];
}

export function parseWhoisDate(value: string | null): string | null {
  if (value === null) {
    return null;
  }
  const text = value.trim();
  if (!/^\d/.test(text)) {
    return null;
  }
  let normalized = text;
  const compactMatch = /^(\d{4})(\d{2})(\d{2})$/.exec(text);
  const dottedYearFirstMatch = /^(\d{4})[./](\d{2})[./](\d{2})(.*)$/.exec(text);
  const dayFirstMatch = /^(\d{2})[./](\d{2})[./](\d{4})(.*)$/.exec(text);
  if (compactMatch !== null) {
    normalized = `${compactMatch[1]}-${compactMatch[2]}-${compactMatch[3]}T00:00:00Z`;
  } else if (dottedYearFirstMatch !== null) {
    normalized = `${dottedYearFirstMatch[1]}-${dottedYearFirstMatch[2]}-${dottedYearFirstMatch[3]}T00:00:00Z`;
  } else if (dayFirstMatch !== null) {
    normalized = `${dayFirstMatch[3]}-${dayFirstMatch[2]}-${dayFirstMatch[1]}T00:00:00Z`;
  } else if (/^\d{4}-\d{2}-\d{2}$/.test(text)) {
    normalized = `${text}T00:00:00Z`;
  } else if (/^\d{2}-[a-z]{3}-\d{4}$/i.test(text)) {
    normalized = `${text.replaceAll('-', ' ')} UTC`;
  }
  const date = new Date(normalized);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

function isRedacted(value: string | null): boolean {
  return value === null || /redacted|privacy|not disclosed|data protected|withheld/i.test(value);
}

export function parseWhoisResponse(
  rawText: string,
  domain: DomainName,
  server: string,
  options: Pick<ResolvedOptions, 'now' | 'includeRaw'>
): RegistrationInfo {
  const fields = parseWhoisFields(rawText);
  const expiresAt = parseWhoisDate(firstValue(fields, FIELD_ALIASES.expiresAt));
  const registrantOrganization = firstValue(fields, FIELD_ALIASES.registrantOrganization);
  const registrantCountry = firstValue(fields, FIELD_ALIASES.registrantCountry);
  const organization = isRedacted(registrantOrganization) ? null : registrantOrganization;
  const dnssec = firstValue(fields, FIELD_ALIASES.dnssec)?.toLowerCase() ?? null;
  const statuses = allValues(fields, FIELD_ALIASES.statuses).map(
    (status) => status.split(/\s+/)[0] ?? status
  );
  const nameServers = allValues(fields, FIELD_ALIASES.nameServers)
    .map((nameServer) => (nameServer.split(/\s+/)[0] ?? '').toLowerCase().replace(/\.$/, ''))
    .filter((nameServer) => nameServer !== '');
  const registration: RegistrationInfo = {
    source: 'whois',
    server,
    domain: domain.registrableDomain,
    registrar: firstValue(fields, FIELD_ALIASES.registrar),
    registrarIanaId: firstValue(fields, FIELD_ALIASES.registrarIanaId),
    registrarUrl: firstValue(fields, FIELD_ALIASES.registrarUrl),
    abuseEmail: firstValue(fields, FIELD_ALIASES.abuseEmail),
    createdAt: parseWhoisDate(firstValue(fields, FIELD_ALIASES.createdAt)),
    updatedAt: parseWhoisDate(firstValue(fields, FIELD_ALIASES.updatedAt)),
    expiresAt,
    daysUntilExpiry: expiresAt === null ? null : daysBetween(options.now, new Date(expiresAt)),
    statuses: [...new Set(statuses)],
    nameServers: [...new Set(nameServers)].sort(),
    dnssecSigned:
      dnssec === null
        ? null
        : dnssec.startsWith('signed') || dnssec === 'yes'
          ? true
          : dnssec.startsWith('unsigned') || dnssec === 'no'
            ? false
            : null,
    registrant:
      organization === null && registrantCountry === null
        ? null
        : { organization, country: registrantCountry },
  };
  if (options.includeRaw) {
    registration.raw = rawText;
  }
  return registration;
}

function isNotFoundResponse(rawText: string): boolean {
  return NOT_FOUND_PATTERNS.some((pattern) => pattern.test(rawText));
}

function readReferral(rawText: string, currentHost: string): string | null {
  const referral = firstValue(parseWhoisFields(rawText), FIELD_ALIASES.referral);
  if (referral === null) {
    return null;
  }
  const host = referral
    .replace(/^[a-z]+:\/\//i, '')
    .replace(/[/:].*$/, '')
    .toLowerCase();
  return HOSTNAME_PATTERN.test(host) && host !== currentHost.toLowerCase() ? host : null;
}

async function discoverWhoisServer(
  topLevelDomain: string,
  options: ResolvedOptions
): Promise<string> {
  const known = KNOWN_WHOIS_SERVERS[topLevelDomain];
  if (known !== undefined) {
    return known;
  }
  const cached = serverDiscoveryCache.get(topLevelDomain);
  if (cached !== undefined) {
    return cached;
  }
  const ianaResponse = await queryWhoisServer(
    { host: IANA_WHOIS_SERVER, port: WHOIS_PORT },
    topLevelDomain,
    options
  );
  const server = parseWhoisFields(ianaResponse).get('whois')?.[0]?.toLowerCase();
  if (server === undefined || !HOSTNAME_PATTERN.test(server)) {
    throw new DomainInfoError(
      'UNSUPPORTED',
      `No WHOIS server is registered for .${topLevelDomain}`
    );
  }
  serverDiscoveryCache.set(topLevelDomain, server, SERVER_DISCOVERY_TIME_TO_LIVE);
  return server;
}

function mergeRegistrations(
  registry: RegistrationInfo,
  registrar: RegistrationInfo
): RegistrationInfo {
  return {
    ...registry,
    registrar: registry.registrar ?? registrar.registrar,
    registrarIanaId: registry.registrarIanaId ?? registrar.registrarIanaId,
    registrarUrl: registry.registrarUrl ?? registrar.registrarUrl,
    abuseEmail: registry.abuseEmail ?? registrar.abuseEmail,
    createdAt: registry.createdAt ?? registrar.createdAt,
    updatedAt: registry.updatedAt ?? registrar.updatedAt,
    expiresAt: registry.expiresAt ?? registrar.expiresAt,
    daysUntilExpiry: registry.daysUntilExpiry ?? registrar.daysUntilExpiry,
    statuses: registry.statuses.length > 0 ? registry.statuses : registrar.statuses,
    nameServers: registry.nameServers.length > 0 ? registry.nameServers : registrar.nameServers,
    dnssecSigned: registry.dnssecSigned ?? registrar.dnssecSigned,
    registrant: registry.registrant ?? registrar.registrant,
    ...(typeof registry.raw === 'string' && typeof registrar.raw === 'string'
      ? { raw: `${registry.raw}\n\n# ${registrar.server}\n\n${registrar.raw}` }
      : {}),
  };
}

export async function fetchWhoisRegistration(
  domain: DomainName,
  options: ResolvedOptions
): Promise<RegistrationInfo> {
  const name = domain.registrableDomain;
  try {
    const target =
      options.whoisServer === undefined
        ? {
            host: await discoverWhoisServer(name.split('.').at(-1) ?? '', options),
            port: WHOIS_PORT,
          }
        : parseWhoisServer(options.whoisServer);
    const buildQuery = QUERY_TEMPLATES[target.host];
    const rawText = await queryWhoisServer(
      target,
      buildQuery === undefined ? name : buildQuery(name),
      options
    );
    if (rawText.trim() === '') {
      throw new DomainInfoError(
        'PROTOCOL_ERROR',
        `WHOIS server ${target.host} sent an empty response`
      );
    }
    if (isNotFoundResponse(rawText)) {
      throw new DomainInfoError(
        'NOT_FOUND',
        `${name} is not registered according to ${target.host}`
      );
    }
    const registryRegistration = parseWhoisResponse(rawText, domain, target.host, options);
    const referralHost =
      options.whoisServer === undefined ? readReferral(rawText, target.host) : null;
    if (referralHost === null) {
      return registryRegistration;
    }
    try {
      const referralText = await queryWhoisServer(
        { host: referralHost, port: WHOIS_PORT },
        name,
        options
      );
      if (referralText.trim() === '' || isNotFoundResponse(referralText)) {
        return registryRegistration;
      }
      return mergeRegistrations(
        registryRegistration,
        parseWhoisResponse(referralText, domain, referralHost, options)
      );
    } catch (error) {
      if (options.signal?.aborted === true) {
        throw error;
      }
      return registryRegistration;
    }
  } catch (error) {
    throw toDomainInfoError(error, `WHOIS lookup for ${name} failed`);
  }
}

export function clearWhoisServerCache(): void {
  serverDiscoveryCache.clear();
}
