import { getServers } from 'node:dns';
import { Resolver } from 'node:dns/promises';
import { describeDnssecAlgorithm } from './algorithms.js';
import {
  DNS_RECORD_TYPES,
  onlyRecordsOfType,
  queryDnsRecords,
  readDnsName,
  type DnsWireRecord,
} from './dns-wire.js';
import { DomainInfoError, readErrorCode, readErrorMessage } from './errors.js';
import type { ResolvedOptions } from './options.js';
import type {
  CaaRecord,
  DnsInfo,
  DnsLookupError,
  DnskeyRecord,
  DnssecInfo,
  DomainName,
  DsRecord,
  HttpsRecord,
  MxRecord,
  SoaRecord,
} from './types.js';

const EMPTY_ANSWER_CODES = new Set(['ENODATA', 'ENOTFOUND']);
const NONEXISTENT_NAME_CODE = 'ENOTFOUND';
const RESOLVER_TRIES = 2;
const RESOLVER_TIMEOUT_DIVISOR = 3;
const DNS_RESPONSE_CODE_NO_ERROR = 0;
const KEY_SIGNING_KEY_FLAGS = 257;
const SVCB_KEY_ALPN = 1;
const SVCB_KEY_PORT = 3;
const SVCB_KEY_IPV4_HINT = 4;
const SVCB_KEY_ECH = 5;
const SVCB_KEY_IPV6_HINT = 6;

export interface DnsClient {
  servers: readonly string[];
  lookup<Result>(
    record: string,
    name: string,
    query: (resolver: Resolver) => Promise<Result>,
    emptyValue: Result
  ): Promise<Result>;
  lookupErrors: DnsLookupError[];
  nonexistentNames: Set<string>;
  attempts: number;
  close(): void;
}

export function createDnsClient(options: ResolvedOptions): DnsClient {
  const resolver = new Resolver({
    timeout: Math.max(1, Math.ceil(options.timeout / RESOLVER_TIMEOUT_DIVISOR)),
    tries: RESOLVER_TRIES,
  });
  if (options.dnsServers !== undefined) {
    resolver.setServers(options.dnsServers);
  }
  const onAbort = (): void => {
    resolver.cancel();
  };
  options.signal?.addEventListener('abort', onAbort, { once: true });
  const client: DnsClient = {
    servers: options.dnsServers ?? getServers(),
    lookupErrors: [],
    nonexistentNames: new Set(),
    attempts: 0,
    async lookup(record, name, query, emptyValue) {
      client.attempts += 1;
      try {
        return await query(resolver);
      } catch (error) {
        const code = readErrorCode(error) ?? 'UNKNOWN';
        if (code === NONEXISTENT_NAME_CODE) {
          client.nonexistentNames.add(name);
        }
        if (!EMPTY_ANSWER_CODES.has(code)) {
          client.lookupErrors.push({ record, name, code });
        }
        return emptyValue;
      }
    },
    close() {
      options.signal?.removeEventListener('abort', onAbort);
    },
  };
  return client;
}

export function joinTxtChunks(records: string[][]): string[] {
  return records.map((chunks) => chunks.join(''));
}

export function lookupTxt(client: DnsClient, name: string): Promise<string[]> {
  return client.lookup(
    'TXT',
    name,
    async (resolver) => joinTxtChunks(await resolver.resolveTxt(name)),
    []
  );
}

export function lookupMx(client: DnsClient, name: string): Promise<MxRecord[]> {
  return client.lookup(
    'MX',
    name,
    async (resolver) => {
      const records = await resolver.resolveMx(name);
      return records
        .map((record) => ({ exchange: record.exchange, priority: record.priority }))
        .sort((left, right) => left.priority - right.priority);
    },
    []
  );
}

function toCaaRecord(record: Record<string, unknown>): CaaRecord | null {
  const critical = record.critical === 128 || record.critical === 1;
  for (const [tag, value] of Object.entries(record)) {
    if (tag !== 'critical' && tag !== 'type' && typeof value === 'string') {
      return { critical, tag, value };
    }
  }
  return null;
}

async function lookupCaa(
  client: DnsClient,
  domain: DomainName
): Promise<{ records: CaaRecord[]; foundAt: string | null }> {
  const candidateNames: string[] = [];
  let currentName = domain.ascii;
  for (;;) {
    candidateNames.push(currentName);
    if (currentName === domain.registrableDomain || !currentName.includes('.')) {
      break;
    }
    currentName = currentName.slice(currentName.indexOf('.') + 1);
  }
  const answers = await Promise.all(
    candidateNames.map((name) =>
      client.lookup(
        'CAA',
        name,
        async (resolver) => {
          const records = await resolver.resolveCaa(name);
          return records
            .map((record) => toCaaRecord(record as unknown as Record<string, unknown>))
            .filter((record): record is CaaRecord => record !== null);
        },
        []
      )
    )
  );
  const foundIndex = answers.findIndex((records) => records.length > 0);
  const foundAt = candidateNames[foundIndex];
  const records = answers[foundIndex];
  return foundAt === undefined || records === undefined
    ? { records: [], foundAt: null }
    : { records, foundAt };
}

function formatIpv6(bytes: Buffer): string {
  const groups: string[] = [];
  for (let offset = 0; offset < 16; offset += 2) {
    groups.push(bytes.readUInt16BE(offset).toString(16));
  }
  return groups.join(':').replace(/(^|:)0(:0)+(:|$)/, '::');
}

export function parseHttpsRecord(record: DnsWireRecord): HttpsRecord {
  const { data } = record;
  if (data.length < 3) {
    throw new DomainInfoError('PROTOCOL_ERROR', 'Truncated HTTPS record');
  }
  const priority = data.readUInt16BE(0);
  const target = readDnsName(data, 2);
  const httpsRecord: HttpsRecord = {
    priority,
    target: target.name === '' ? '.' : target.name,
    alpn: [],
    port: null,
    encryptedClientHello: false,
    ipv4Hints: [],
    ipv6Hints: [],
  };
  let offset = target.end;
  while (offset + 4 <= data.length) {
    const key = data.readUInt16BE(offset);
    const valueLength = data.readUInt16BE(offset + 2);
    const value = data.subarray(offset + 4, offset + 4 + valueLength);
    offset += 4 + valueLength;
    if (key === SVCB_KEY_ALPN) {
      let alpnOffset = 0;
      while (alpnOffset < value.length) {
        const identifierLength = value[alpnOffset] ?? 0;
        httpsRecord.alpn.push(
          value.toString('ascii', alpnOffset + 1, alpnOffset + 1 + identifierLength)
        );
        alpnOffset += 1 + identifierLength;
      }
    } else if (key === SVCB_KEY_PORT && value.length === 2) {
      httpsRecord.port = value.readUInt16BE(0);
    } else if (key === SVCB_KEY_IPV4_HINT) {
      for (let hintOffset = 0; hintOffset + 4 <= value.length; hintOffset += 4) {
        httpsRecord.ipv4Hints.push([...value.subarray(hintOffset, hintOffset + 4)].join('.'));
      }
    } else if (key === SVCB_KEY_ECH) {
      httpsRecord.encryptedClientHello = true;
    } else if (key === SVCB_KEY_IPV6_HINT) {
      for (let hintOffset = 0; hintOffset + 16 <= value.length; hintOffset += 16) {
        httpsRecord.ipv6Hints.push(formatIpv6(value.subarray(hintOffset, hintOffset + 16)));
      }
    }
  }
  return httpsRecord;
}

export function parseDsRecord(record: DnsWireRecord): DsRecord {
  if (record.data.length < 4) {
    throw new DomainInfoError('PROTOCOL_ERROR', 'Truncated DS record');
  }
  const algorithm = record.data.readUInt8(2);
  return {
    keyTag: record.data.readUInt16BE(0),
    algorithm,
    algorithmName: describeDnssecAlgorithm(algorithm),
    digestType: record.data.readUInt8(3),
  };
}

export function parseDnskeyRecord(record: DnsWireRecord): DnskeyRecord {
  if (record.data.length < 4) {
    throw new DomainInfoError('PROTOCOL_ERROR', 'Truncated DNSKEY record');
  }
  const flags = record.data.readUInt16BE(0);
  const algorithm = record.data.readUInt8(3);
  return {
    flags,
    keySigningKey: flags === KEY_SIGNING_KEY_FLAGS,
    algorithm,
    algorithmName: describeDnssecAlgorithm(algorithm),
  };
}

async function lookupHttpsRecords(
  client: DnsClient,
  name: string,
  options: ResolvedOptions
): Promise<HttpsRecord[]> {
  try {
    const response = await queryDnsRecords(client.servers, name, DNS_RECORD_TYPES.HTTPS, options);
    return onlyRecordsOfType(response, DNS_RECORD_TYPES.HTTPS)
      .map(parseHttpsRecord)
      .sort((left, right) => left.priority - right.priority);
  } catch (error) {
    if (error instanceof DomainInfoError && error.code === 'ABORTED') {
      throw error;
    }
    return [];
  }
}

async function lookupDnssec(
  client: DnsClient,
  zone: string,
  options: ResolvedOptions
): Promise<DnssecInfo> {
  try {
    const [dsResponse, dnskeyResponse] = await Promise.all([
      queryDnsRecords(client.servers, zone, DNS_RECORD_TYPES.DS, options),
      queryDnsRecords(client.servers, zone, DNS_RECORD_TYPES.DNSKEY, options),
    ]);
    if (dsResponse.responseCode !== DNS_RESPONSE_CODE_NO_ERROR) {
      return {
        status: 'unknown',
        ds: [],
        dnskeys: [],
        reason: `The resolver answered the DS query with response code ${dsResponse.responseCode}.`,
      };
    }
    const ds = onlyRecordsOfType(dsResponse, DNS_RECORD_TYPES.DS).map(parseDsRecord);
    const dnskeys = onlyRecordsOfType(dnskeyResponse, DNS_RECORD_TYPES.DNSKEY).map(
      parseDnskeyRecord
    );
    return { status: ds.length > 0 ? 'signed' : 'unsigned', ds, dnskeys, reason: null };
  } catch (error) {
    if (error instanceof DomainInfoError && error.code === 'ABORTED') {
      throw error;
    }
    return {
      status: 'unknown',
      ds: [],
      dnskeys: [],
      reason: `DNSSEC records could not be queried: ${readErrorMessage(error)}`,
    };
  }
}

export async function inspectDns(domain: DomainName, options: ResolvedOptions): Promise<DnsInfo> {
  const client = createDnsClient(options);
  const name = domain.ascii;
  const zone = domain.registrableDomain;
  try {
    const [a, aaaa, cname, mx, txt, ns, soa, caa, https, dnssec] = await Promise.all([
      client.lookup('A', name, (resolver) => resolver.resolve4(name), []),
      client.lookup('AAAA', name, (resolver) => resolver.resolve6(name), []),
      client.lookup<string | null>(
        'CNAME',
        name,
        async (resolver) => (await resolver.resolveCname(name))[0] ?? null,
        null
      ),
      lookupMx(client, name),
      lookupTxt(client, name),
      client.lookup('NS', zone, async (resolver) => (await resolver.resolveNs(zone)).sort(), []),
      client.lookup<SoaRecord | null>(
        'SOA',
        zone,
        async (resolver) => {
          const record = await resolver.resolveSoa(zone);
          return {
            primaryNameServer: record.nsname,
            hostmaster: record.hostmaster,
            serial: record.serial,
            refresh: record.refresh,
            retry: record.retry,
            expire: record.expire,
            minimumTtl: record.minttl,
          };
        },
        null
      ),
      lookupCaa(client, domain),
      lookupHttpsRecords(client, name, options),
      lookupDnssec(client, zone, options),
    ]);
    if (options.signal?.aborted === true) {
      throw new DomainInfoError('ABORTED', 'The operation was aborted');
    }
    if (client.lookupErrors.length >= client.attempts) {
      const firstError = client.lookupErrors[0];
      throw new DomainInfoError(
        firstError?.code === 'ETIMEOUT' ? 'TIMEOUT' : 'DNS_FAILED',
        `All DNS lookups for ${name} failed (${firstError?.code ?? 'UNKNOWN'})`
      );
    }
    const exists =
      !client.nonexistentNames.has(name) || a.length > 0 || aaaa.length > 0 || cname !== null;
    return {
      name,
      zone,
      exists,
      a,
      aaaa,
      cname,
      mx,
      txt,
      ns,
      soa,
      caa,
      https,
      dnssec,
      lookupErrors: client.lookupErrors,
    };
  } finally {
    client.close();
  }
}
