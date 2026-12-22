import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { clearCache, fetchDomainInfo, parseDomain, type FetchOptions } from '../src/index.js';
import { parseRdapBootstrap, parseRdapDomain } from '../src/rdap.js';
import {
  parseWhoisDate,
  parseWhoisFields,
  parseWhoisResponse,
  parseWhoisServer,
} from '../src/whois.js';
import { WHOIS_RESPONSE } from './helpers/scenario.js';
import { startHttpServer, startWhoisServer, type RunningServer } from './helpers/servers.js';

const NOW = new Date('2027-01-01T00:00:00Z');

const RDAP_DOCUMENT = {
  objectClassName: 'domain',
  ldhName: 'EXAMPLE.TEST',
  status: ['client transfer prohibited', 'active'],
  events: [
    { eventAction: 'registration', eventDate: '2015-03-01T10:00:00Z' },
    { eventAction: 'expiration', eventDate: '2027-01-21T00:00:00Z' },
    { eventAction: 'last changed', eventDate: '2026-06-01T00:00:00Z' },
    { eventAction: 'last update of RDAP database', eventDate: '2026-12-21T00:00:00Z' },
  ],
  nameservers: [{ ldhName: 'NS2.EXAMPLE.TEST' }, { ldhName: 'NS1.EXAMPLE.TEST' }],
  secureDNS: { delegationSigned: true },
  entities: [
    {
      roles: ['registrar'],
      publicIds: [{ type: 'IANA Registrar ID', identifier: '9999' }],
      links: [{ rel: 'about', type: 'text/html', href: 'https://registrar.example' }],
      vcardArray: [
        'vcard',
        [
          ['version', {}, 'text', '4.0'],
          ['fn', {}, 'text', 'Fixture Registrar Inc.'],
        ],
      ],
      entities: [
        {
          roles: ['abuse'],
          vcardArray: [
            'vcard',
            [
              ['fn', {}, 'text', 'Abuse'],
              ['email', {}, 'text', 'abuse@registrar.example'],
            ],
          ],
        },
      ],
    },
    {
      roles: ['registrant'],
      vcardArray: [
        'vcard',
        [
          ['fn', {}, 'text', 'Example Org'],
          ['adr', { cc: 'DE' }, 'text', ['', '', '', '', '', '', 'Germany']],
        ],
      ],
    },
  ],
};

describe('WHOIS parsing', () => {
  const domain = parseDomain('example.test');

  it('parses a registry response', () => {
    const registration = parseWhoisResponse(WHOIS_RESPONSE, domain, 'whois.fixture.test', {
      now: NOW,
      includeRaw: false,
    });
    expect(registration).toEqual({
      source: 'whois',
      server: 'whois.fixture.test',
      domain: 'example.test',
      registrar: 'Fixture Registrar Inc.',
      registrarIanaId: '9999',
      registrarUrl: 'https://registrar.example',
      abuseEmail: 'abuse@registrar.example',
      createdAt: '2015-03-01T10:00:00.000Z',
      updatedAt: '2026-01-15T08:30:00.000Z',
      expiresAt: '2030-03-01T10:00:00.000Z',
      daysUntilExpiry: 1155,
      statuses: ['clientTransferProhibited', 'clientDeleteProhibited'],
      nameServers: ['ns1.example.test', 'ns2.example.test'],
      dnssecSigned: true,
      registrant: { organization: null, country: 'DE' },
    });
  });

  it('parses registry specific layouts', () => {
    const denicStyle = [
      'Domain: example.test',
      'Nserver: ns1.example.test',
      'Nserver: ns2.example.test 192.0.2.1',
      'Status: connect',
      'Changed: 2025-11-02T09:15:00+01:00',
    ].join('\n');
    const registration = parseWhoisResponse(denicStyle, domain, 'whois.denic.de', {
      now: NOW,
      includeRaw: true,
    });
    expect(registration.statuses).toEqual(['connect']);
    expect(registration.nameServers).toEqual(['ns1.example.test', 'ns2.example.test']);
    expect(registration.updatedAt).toBe('2025-11-02T08:15:00.000Z');
    expect(registration.expiresAt).toBeNull();
    expect(registration.daysUntilExpiry).toBeNull();
    expect(registration.registrant).toBeNull();
    expect(registration.raw).toBe(denicStyle);
  });

  it('parses many date formats', () => {
    expect(parseWhoisDate('2030-03-01T10:00:00Z')).toBe('2030-03-01T10:00:00.000Z');
    expect(parseWhoisDate('2030-03-01')).toBe('2030-03-01T00:00:00.000Z');
    expect(parseWhoisDate('20300301')).toBe('2030-03-01T00:00:00.000Z');
    expect(parseWhoisDate('2030.03.01')).toBe('2030-03-01T00:00:00.000Z');
    expect(parseWhoisDate('01.03.2030')).toBe('2030-03-01T00:00:00.000Z');
    expect(parseWhoisDate('01-Mar-2030')).toBe('2030-03-01T00:00:00.000Z');
    expect(parseWhoisDate('before Aug-1996')).toBeNull();
    expect(parseWhoisDate(null)).toBeNull();
  });

  it('ignores comments and keeps repeated fields', () => {
    const fields = parseWhoisFields(
      '% comment\n# note\nName Server: a\nName Server: b\nEmpty:\nno separator'
    );
    expect(fields.get('name server')).toEqual(['a', 'b']);
    expect(fields.has('empty')).toBe(false);
  });

  it('validates WHOIS server names', () => {
    expect(parseWhoisServer('whois.nic.io')).toEqual({ host: 'whois.nic.io', port: 43 });
    expect(parseWhoisServer('127.0.0.1:4343')).toEqual({ host: '127.0.0.1', port: 4343 });
    expect(() => parseWhoisServer('bad host/')).toThrow('Invalid WHOIS server');
  });
});

describe('RDAP parsing', () => {
  it('parses a domain document', () => {
    const registration = parseRdapDomain(
      RDAP_DOCUMENT,
      parseDomain('www.example.test'),
      'https://rdap.fixture.test',
      { now: NOW, includeRaw: false }
    );
    expect(registration).toEqual({
      source: 'rdap',
      server: 'https://rdap.fixture.test',
      domain: 'example.test',
      registrar: 'Fixture Registrar Inc.',
      registrarIanaId: '9999',
      registrarUrl: 'https://registrar.example',
      abuseEmail: 'abuse@registrar.example',
      createdAt: '2015-03-01T10:00:00.000Z',
      updatedAt: '2026-06-01T00:00:00.000Z',
      expiresAt: '2027-01-21T00:00:00.000Z',
      daysUntilExpiry: 20,
      statuses: ['client transfer prohibited', 'active'],
      nameServers: ['ns1.example.test', 'ns2.example.test'],
      dnssecSigned: true,
      registrant: { organization: 'Example Org', country: 'DE' },
    });
  });

  it('survives sparse and malformed documents', () => {
    const registration = parseRdapDomain(
      { events: 'nope', entities: [null, 5] },
      parseDomain('example.test'),
      'https://rdap.fixture.test',
      { now: NOW, includeRaw: true }
    );
    expect(registration.registrar).toBeNull();
    expect(registration.statuses).toEqual([]);
    expect(registration.registrant).toBeNull();
    expect(registration.raw).toEqual({ events: 'nope', entities: [null, 5] });
    expect(() =>
      parseRdapDomain('text', parseDomain('example.test'), 'x', { now: NOW, includeRaw: false })
    ).toThrow('not a JSON object');
  });

  it('reads the IANA bootstrap registry and prefers HTTPS services', () => {
    const servers = parseRdapBootstrap({
      services: [
        [
          ['com', 'NET'],
          ['http://insecure.example/', 'https://rdap.verisign.example/com/v1/'],
        ],
        [['onlyhttp'], ['http://rdap.example/']],
        'broken',
      ],
    });
    expect(servers.get('com')).toBe('https://rdap.verisign.example/com/v1/');
    expect(servers.get('net')).toBe('https://rdap.verisign.example/com/v1/');
    expect(servers.has('onlyhttp')).toBe(false);
    expect(parseRdapBootstrap(null).size).toBe(0);
  });
});

describe('registration inspection', () => {
  const servers: RunningServer[] = [];
  const baseOptions: FetchOptions = {
    sections: ['registration'],
    timeout: 2000,
    retries: 0,
    now: NOW,
  };

  beforeEach(() => {
    clearCache();
  });

  afterEach(async () => {
    await Promise.all(servers.splice(0).map((server) => server.close()));
  });

  async function startRdap(
    status: number,
    body: unknown
  ): Promise<{ url: string; requests: string[] }> {
    const requests: string[] = [];
    const server = await startHttpServer((request, response) => {
      requests.push(request.url ?? '');
      response.writeHead(status, { 'content-type': 'application/rdap+json' });
      response.end(typeof body === 'string' ? body : JSON.stringify(body));
    });
    servers.push(server);
    return { url: `http://127.0.0.1:${server.port}/rdap/`, requests };
  }

  async function startWhois(
    response: string
  ): Promise<Awaited<ReturnType<typeof startWhoisServer>>> {
    const server = await startWhoisServer(() => response);
    servers.push(server);
    return server;
  }

  it('uses RDAP and queries the registrable domain', async () => {
    const rdap = await startRdap(200, RDAP_DOCUMENT);
    const info = await fetchDomainInfo('www.example.test', {
      ...baseOptions,
      registrationSource: 'rdap',
      rdapBaseUrl: rdap.url,
    });
    expect(info.errors).toEqual([]);
    expect(rdap.requests).toEqual(['/rdap/domain/example.test']);
    expect(info.registration?.source).toBe('rdap');
    expect(info.registration?.daysUntilExpiry).toBe(20);
    expect(info.findings.map((finding) => `${finding.severity}:${finding.id}`)).toEqual([
      'high:registration.expiring-soon',
    ]);
  });

  it('falls back to WHOIS when RDAP fails', async () => {
    const rdap = await startRdap(500, 'broken');
    const whois = await startWhois(WHOIS_RESPONSE);
    const info = await fetchDomainInfo('example.test', {
      ...baseOptions,
      rdapBaseUrl: rdap.url,
      whoisServer: `127.0.0.1:${whois.port}`,
    });
    expect(info.errors).toEqual([]);
    expect(info.registration?.source).toBe('whois');
    expect(whois.queries).toEqual(['example.test']);
  });

  it('reports unregistered domains from RDAP without asking WHOIS', async () => {
    const rdap = await startRdap(404, {});
    const whois = await startWhois(WHOIS_RESPONSE);
    const info = await fetchDomainInfo('example.test', {
      ...baseOptions,
      rdapBaseUrl: rdap.url,
      whoisServer: `127.0.0.1:${whois.port}`,
    });
    expect(info.registration).toBeNull();
    expect(info.errors[0]).toMatchObject({ section: 'registration', code: 'NOT_FOUND' });
    expect(whois.queries).toEqual([]);
  });

  it('reports unregistered domains from WHOIS', async () => {
    const whois = await startWhois('No match for "EXAMPLE.TEST".\r\n');
    const info = await fetchDomainInfo('example.test', {
      ...baseOptions,
      registrationSource: 'whois',
      whoisServer: `127.0.0.1:${whois.port}`,
    });
    expect(info.errors[0]).toMatchObject({ section: 'registration', code: 'NOT_FOUND' });
  });

  it('reports both failures when RDAP and WHOIS fail', async () => {
    const rdap = await startRdap(200, 'not json');
    const whois = await startWhois('');
    const info = await fetchDomainInfo('example.test', {
      ...baseOptions,
      rdapBaseUrl: rdap.url,
      whoisServer: `127.0.0.1:${whois.port}`,
    });
    expect(info.errors[0]?.message).toContain('RDAP response');
    expect(info.errors[0]?.message).toContain('WHOIS server');
  });

  it('caches results and can bypass the cache', async () => {
    const whois = await startWhois(WHOIS_RESPONSE);
    const options: FetchOptions = {
      ...baseOptions,
      registrationSource: 'whois',
      whoisServer: `127.0.0.1:${whois.port}`,
    };
    await fetchDomainInfo('example.test', options);
    const cached = await fetchDomainInfo('www.example.test', {
      ...options,
      now: new Date('2030-02-27T10:00:00Z'),
    });
    expect(whois.queries).toHaveLength(1);
    expect(cached.registration?.daysUntilExpiry).toBe(2);
    await fetchDomainInfo('example.test', { ...options, cache: false });
    expect(whois.queries).toHaveLength(2);
    clearCache();
    await fetchDomainInfo('example.test', options);
    expect(whois.queries).toHaveLength(3);
  });

  it('flags expired registrations and missing transfer locks', async () => {
    const rdap = await startRdap(200, {
      ...RDAP_DOCUMENT,
      status: ['active'],
      events: [{ eventAction: 'expiration', eventDate: '2026-12-01T00:00:00Z' }],
    });
    const info = await fetchDomainInfo('example.test', {
      ...baseOptions,
      registrationSource: 'rdap',
      rdapBaseUrl: rdap.url,
    });
    expect(info.findings.map((finding) => `${finding.severity}:${finding.id}`)).toEqual([
      'critical:registration.expired',
      'info:registration.no-transfer-lock',
    ]);
  });
});
