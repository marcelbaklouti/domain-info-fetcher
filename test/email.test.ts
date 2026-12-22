import { generateKeyPairSync } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import { parseDkim, parseDmarc, parseSpf } from '../src/email.js';
import { fetchDomainInfo, type FetchOptions } from '../src/index.js';
import { createHealthyZone } from './helpers/scenario.js';
import { startDnsServer, type DnsZone } from './helpers/servers.js';

function createRsaDkimRecord(modulusLength: number): string {
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength });
  const encoded = publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  return `v=DKIM1; k=rsa; p=${encoded}`;
}

function splitIntoChunks(text: string): string[] {
  return text.match(/.{1,200}/g) ?? [];
}

describe('email record parsers', () => {
  it('parses SPF records', () => {
    expect(parseSpf(['other', 'v=spf1 include:_spf.google.com include:mail.example ~all'])).toEqual(
      {
        record: 'v=spf1 include:_spf.google.com include:mail.example ~all',
        recordCount: 1,
        allQualifier: '~',
        includes: ['_spf.google.com', 'mail.example'],
        redirect: null,
      }
    );
    expect(parseSpf(['v=spf1 all']).allQualifier).toBe('+');
    expect(parseSpf(['v=spf1 redirect=_spf.example.com'])).toMatchObject({
      allQualifier: null,
      redirect: '_spf.example.com',
    });
    expect(parseSpf(['v=spf1 -all', 'v=spf1 +all']).recordCount).toBe(2);
    expect(parseSpf(['v=spf10 -all', 'unrelated'])).toMatchObject({ record: null, recordCount: 0 });
  });

  it('parses DMARC records', () => {
    expect(
      parseDmarc(
        ['v=DMARC1; p=Quarantine; pct=50; rua=mailto:a@example.com, mailto:b@example.com'],
        '_dmarc.example.com'
      )
    ).toEqual({
      record: 'v=DMARC1; p=Quarantine; pct=50; rua=mailto:a@example.com, mailto:b@example.com',
      foundAt: '_dmarc.example.com',
      policy: 'quarantine',
      subdomainPolicy: null,
      percentage: 50,
      aggregateReportUris: ['mailto:a@example.com', 'mailto:b@example.com'],
    });
    expect(parseDmarc(['v=spf1 -all'], '_dmarc.example.com')).toBeNull();
  });

  it('parses DKIM keys', () => {
    expect(parseDkim('s1', [createRsaDkimRecord(2048)])).toEqual({
      selector: 's1',
      keyType: 'rsa',
      keyBits: 2048,
      revoked: false,
    });
    expect(parseDkim('old', ['v=DKIM1; p='])).toEqual({
      selector: 'old',
      keyType: 'rsa',
      keyBits: null,
      revoked: true,
    });
    expect(parseDkim('bad', ['v=DKIM1; p=not-a-key'])?.keyBits).toBeNull();
    expect(parseDkim('none', ['unrelated text'])).toBeNull();
  });
});

describe('email inspection', () => {
  let server: Awaited<ReturnType<typeof startDnsServer>> | undefined;

  async function start(zone: DnsZone): Promise<FetchOptions> {
    server = await startDnsServer(zone);
    return { sections: ['email'], dnsServers: [server.address], timeout: 2000, retries: 0 };
  }

  afterEach(async () => {
    await server?.close();
    server = undefined;
  });

  it('reads a well configured mail domain', async () => {
    const options = await start(createHealthyZone());
    const { email, findings, errors } = await fetchDomainInfo('example.test', options);
    expect(errors).toEqual([]);
    expect(email?.domain).toBe('example.test');
    expect(email?.spf.allQualifier).toBe('-');
    expect(email?.dmarc.policy).toBe('reject');
    expect(email?.dkim).toEqual([
      { selector: 'default', keyType: 'ed25519', keyBits: 256, revoked: false },
    ]);
    expect(email?.mtaSts.id).toBe('20261221');
    expect(email?.tlsReporting.record).toContain('TLSRPTv1');
    expect(findings).toEqual([]);
  });

  it('evaluates the registrable domain for subdomains without their own mail setup', async () => {
    const options = await start(createHealthyZone());
    const { email } = await fetchDomainInfo('www.example.test', options);
    expect(email?.domain).toBe('example.test');
    expect(email?.dmarc.foundAt).toBe('_dmarc.example.test');
  });

  it('falls back to the organizational DMARC record for mail subdomains', async () => {
    const zone = createHealthyZone();
    zone['mail.example.test'] = [
      { type: 'MX', priority: 5, exchange: 'mx.example.test' },
      { type: 'TXT', chunks: ['v=spf1 mx -all'] },
    ];
    const options = await start(zone);
    const { email } = await fetchDomainInfo('mail.example.test', options);
    expect(email?.domain).toBe('mail.example.test');
    expect(email?.mx).toEqual([{ exchange: 'mx.example.test', priority: 5 }]);
    expect(email?.dmarc.foundAt).toBe('_dmarc.example.test');
  });

  it('reports missing and weak email protection', async () => {
    const options = await start({
      'example.test': [
        { type: 'MX', priority: 10, exchange: 'mail.example.test' },
        { type: 'TXT', chunks: ['v=spf1 +all'] },
      ],
      '_dmarc.example.test': [{ type: 'TXT', chunks: ['v=DMARC1; p=none'] }],
      'legacy._domainkey.example.test': [
        { type: 'TXT', chunks: splitIntoChunks(createRsaDkimRecord(1024)) },
      ],
    });
    const { email, findings } = await fetchDomainInfo('example.test', {
      ...options,
      dkimSelectors: ['legacy', 'absent'],
    });
    expect(email?.dkim).toEqual([
      { selector: 'legacy', keyType: 'rsa', keyBits: 1024, revoked: false },
    ]);
    expect(findings.map((finding) => `${finding.severity}:${finding.id}`)).toEqual([
      'high:email.spf-permissive',
      'low:email.dmarc-policy-none',
      'low:email.dkim-weak-key',
      'info:email.mta-sts-missing',
    ]);
  });

  it('reports domains without SPF and DMARC', async () => {
    const options = await start({ 'example.test': [{ type: 'A', address: '192.0.2.1' }] });
    const { findings } = await fetchDomainInfo('example.test', options);
    expect(findings.map((finding) => finding.id).sort()).toEqual([
      'email.dmarc-missing',
      'email.spf-missing',
    ]);
  });

  it('reports duplicate and neutral SPF records', async () => {
    const duplicate = await start({
      'example.test': [
        { type: 'TXT', chunks: ['v=spf1 -all'] },
        { type: 'TXT', chunks: ['v=spf1 mx -all'] },
      ],
    });
    expect(
      (await fetchDomainInfo('example.test', duplicate)).findings.map((finding) => finding.id)
    ).toContain('email.spf-multiple');
    await server?.close();
    const neutral = await start({ 'example.test': [{ type: 'TXT', chunks: ['v=spf1 mx ?all'] }] });
    expect(
      (await fetchDomainInfo('example.test', neutral)).findings.map((finding) => finding.id)
    ).toContain('email.spf-neutral');
  });
});
