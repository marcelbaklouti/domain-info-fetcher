import { afterEach, describe, expect, it } from 'vitest';
import {
  decodeDnsResponse,
  encodeDnsName,
  encodeDnsQuery,
  parseDnsServerAddress,
  queryDnsRecords,
  readDnsName,
} from '../src/dns-wire.js';
import { joinTxtChunks } from '../src/dns.js';
import { DomainInfoError, fetchDomainInfo, type FetchOptions } from '../src/index.js';
import { createHealthyZone } from './helpers/scenario.js';
import { startDnsServer, type DnsZone } from './helpers/servers.js';

describe('DNS wire format', () => {
  it('encodes names and queries', () => {
    expect([...encodeDnsName('a.bc.')]).toEqual([1, 97, 2, 98, 99, 0]);
    const query = encodeDnsQuery(0x1234, 'example.test', 43);
    expect(query.readUInt16BE(0)).toBe(0x1234);
    expect(query.readUInt16BE(4)).toBe(1);
    expect(query.readUInt16BE(10)).toBe(1);
    expect(readDnsName(query, 12).name).toBe('example.test');
    expect(() => encodeDnsName(`${'a'.repeat(64)}.test`)).toThrow(DomainInfoError);
  });

  it('follows compression pointers and rejects loops', () => {
    const message = Buffer.concat([
      Buffer.alloc(12),
      encodeDnsName('example.test'),
      Buffer.from([3, 119, 119, 119, 0xc0, 12]),
    ]);
    expect(readDnsName(message, 26)).toEqual({ name: 'www.example.test', end: 32 });
    const loop = Buffer.from([0xc0, 0x00]);
    expect(() => readDnsName(loop, 0)).toThrow(DomainInfoError);
    expect(() => readDnsName(Buffer.from([5, 97]), 0)).toThrow(DomainInfoError);
  });

  it('rejects short responses and tolerates truncated ones', () => {
    expect(() => decodeDnsResponse(Buffer.alloc(5))).toThrow(DomainInfoError);
    const truncated = Buffer.alloc(12);
    truncated.writeUInt16BE(0x8380, 2);
    truncated.writeUInt16BE(4, 6);
    expect(decodeDnsResponse(truncated)).toMatchObject({ truncated: true, answers: [] });
  });

  it('parses server addresses', () => {
    expect(parseDnsServerAddress('1.1.1.1')).toEqual({ address: '1.1.1.1', port: 53 });
    expect(parseDnsServerAddress('127.0.0.1:5353')).toEqual({ address: '127.0.0.1', port: 5353 });
    expect(parseDnsServerAddress('2606:4700:4700::1111')).toEqual({
      address: '2606:4700:4700::1111',
      port: 53,
    });
    expect(parseDnsServerAddress('[::1]:5353')).toEqual({ address: '::1', port: 5353 });
    expect(() => parseDnsServerAddress('dns.example')).toThrow(DomainInfoError);
  });

  it('joins TXT chunks into whole records', () => {
    expect(joinTxtChunks([['v=spf1 ', '-all'], ['other']])).toEqual(['v=spf1 -all', 'other']);
  });

  it('fails without servers', async () => {
    await expect(
      queryDnsRecords([], 'example.test', 43, { timeout: 100, signal: undefined })
    ).rejects.toThrow('No DNS servers are configured');
  });
});

describe('DNS inspection', () => {
  let server: Awaited<ReturnType<typeof startDnsServer>> | undefined;

  async function start(zone: DnsZone, refuseEverything = false): Promise<FetchOptions> {
    server = await startDnsServer(zone, { refuseEverything });
    return { sections: ['dns'], dnsServers: [server.address], timeout: 2000, retries: 0 };
  }

  afterEach(async () => {
    await server?.close();
    server = undefined;
  });

  it('collects all record types', async () => {
    const options = await start(createHealthyZone());
    const { dns, errors, findings } = await fetchDomainInfo('example.test', options);
    expect(errors).toEqual([]);
    expect(dns).toMatchObject({
      name: 'example.test',
      zone: 'example.test',
      a: ['192.0.2.10'],
      aaaa: ['2001:db8::10'],
      cname: null,
      mx: [{ exchange: 'mail.example.test', priority: 10 }],
      ns: ['ns1.example.test', 'ns2.example.test'],
      txt: ['v=spf1 include:_spf.example.test -all', 'site-verification=abc'],
      caa: {
        records: [{ critical: false, tag: 'issue', value: 'fixture-ca.test' }],
        foundAt: 'example.test',
      },
      lookupErrors: [],
    });
    expect(dns?.soa).toMatchObject({ primaryNameServer: 'ns1.example.test', serial: 2026122101 });
    expect(dns?.https).toEqual([
      {
        priority: 1,
        target: '.',
        alpn: ['h3', 'h2'],
        port: null,
        encryptedClientHello: true,
        ipv4Hints: [],
        ipv6Hints: [],
      },
    ]);
    expect(dns?.dnssec.status).toBe('signed');
    expect(dns?.dnssec.ds).toEqual([
      { keyTag: 12345, algorithm: 13, algorithmName: 'ECDSA P-256/SHA-256', digestType: 2 },
    ]);
    expect(dns?.dnssec.dnskeys.map((key) => key.keySigningKey)).toEqual([true, false]);
    expect(findings).toEqual([]);
  });

  it('uses host records for subdomains and zone records for the registrable domain', async () => {
    const options = await start(createHealthyZone());
    const { dns } = await fetchDomainInfo('www.example.test', options);
    expect(dns?.name).toBe('www.example.test');
    expect(dns?.zone).toBe('example.test');
    expect(dns?.cname).toBe('example.test');
    expect(dns?.ns).toEqual(['ns1.example.test', 'ns2.example.test']);
    expect(dns?.caa.foundAt).toBe('example.test');
    expect(dns?.dnssec.status).toBe('signed');
  });

  it('reports missing hardening as findings', async () => {
    const options = await start({
      'example.test': [
        { type: 'A', address: '192.0.2.1' },
        { type: 'NS', target: 'ns1.example.test' },
        { type: 'DS', keyTag: 1, algorithm: 5, digestType: 1, digest: 'ab'.repeat(20) },
      ],
    });
    const { dns, findings } = await fetchDomainInfo('example.test', options);
    expect(dns?.dnssec.ds[0]?.algorithmName).toBe('RSA/SHA-1');
    expect(findings.map((finding) => finding.id).sort()).toEqual(
      [
        'dns.caa-missing',
        'dns.dnssec-weak-algorithm',
        'dns.no-ipv6',
        'dns.single-name-server',
      ].sort()
    );
  });

  it('marks unsigned zones and hosts without addresses', async () => {
    const options = await start({
      'example.test': [
        { type: 'NS', target: 'a.test' },
        { type: 'NS', target: 'b.test' },
      ],
    });
    const { dns, findings } = await fetchDomainInfo('example.test', options);
    expect(dns?.dnssec.status).toBe('unsigned');
    const identifiers = findings.map((finding) => finding.id);
    expect(identifiers).toContain('dns.dnssec-unsigned');
    expect(identifiers).toContain('dns.no-address');
  });

  it('returns empty records for names that do not exist', async () => {
    const options = await start({});
    const { dns, errors } = await fetchDomainInfo('missing.test', options);
    expect(errors).toEqual([]);
    expect(dns?.a).toEqual([]);
    expect(dns?.ns).toEqual([]);
    expect(dns?.dnssec.status).toBe('unknown');
  });

  it('records a section error when the resolver refuses every query', async () => {
    const options = await start({}, true);
    const info = await fetchDomainInfo('example.test', options);
    expect(info.dns).toBeNull();
    expect(info.errors[0]).toMatchObject({ section: 'dns', code: 'DNS_FAILED' });
  });
});
