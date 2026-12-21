import * as dgram from 'node:dgram';
import * as net from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { certificateExpiryThresholds } from '../src/audit.js';
import { parseCliArguments, UsageError } from '../src/cli-arguments.js';
import { EXIT_CODES, runCli } from '../src/cli-runner.js';
import { queryDnsRecords } from '../src/dns-wire.js';
import { readSecurityHeaders } from '../src/http.js';
import {
  assessPostQuantum,
  auditDomain,
  clearCache,
  fetchDomainInfo,
  formatReport,
  parseDomain,
  type CertificateInfo,
  type DomainInfo,
  type EmailInfo,
} from '../src/index.js';
import {
  parseWhoisDate,
  parseWhoisFields,
  parseWhoisResponse,
  parseWhoisServer,
} from '../src/whois.js';
import { fixtures } from './helpers/fixtures.js';
import { startScenario, type Scenario } from './helpers/scenario.js';
import { startHttpServer, startHttpsServer, startWhoisServer } from './helpers/servers.js';

const closers: (() => Promise<void> | void)[] = [];

afterEach(async () => {
  for (const close of closers.splice(0)) {
    await close();
  }
  clearCache();
});

async function useScenario(setup?: Parameters<typeof startScenario>[0]): Promise<Scenario> {
  const scenario = await startScenario(setup);
  closers.push(scenario.close);
  return scenario;
}

async function runCommand(argv: string[]): Promise<{ exitCode: number; errorOutput: string }> {
  let errorOutput = '';
  const exitCode = await runCli(argv, {
    writeOutput: () => undefined,
    writeError: (text) => {
      errorOutput += text;
    },
    readStandardInput: () => Promise.resolve(''),
    standardInputIsTerminal: true,
    standardOutputIsTerminal: false,
    environmentVariables: {},
  });
  return { exitCode, errorOutput };
}

describe('command line exit codes', () => {
  it('fails when a monitored check could not run', async () => {
    const scenario = await useScenario();
    const result = await runCommand([
      'example.test',
      '--only',
      'tls,dns',
      '--cert-days',
      '21',
      '--resolve-to',
      '127.0.0.1',
      '--port',
      '1',
      '--dns-server',
      scenario.dnsServer.address,
      '--retries',
      '0',
    ]);
    expect(result.exitCode).toBe(EXIT_CODES.lookupFailed);
    expect(result.errorOutput).toContain('example.test: tls check failed');
  });

  it('rejects thresholds whose check is skipped', () => {
    expect(() => parseCliArguments(['a.com', '--cert-days', '10', '--only', 'dns'])).toThrow(
      UsageError
    );
    expect(() => parseCliArguments(['a.com', '--domain-days', '10', '--quick'])).toThrow(
      /needs the registration check/
    );
    expect(() => parseCliArguments(['a.com', '--min-agent-level', '2', '--skip', 'agent'])).toThrow(
      /needs the agent check/
    );
    expect(() => parseCliArguments(['a.com', '--min-agent-level', '6'])).toThrow(UsageError);
  });

  it('fails when the agent readiness level is below the requested level', async () => {
    const scenario = await useScenario();
    const result = await runCommand([
      'example.test',
      '--only',
      'agent',
      '--min-agent-level',
      '1',
      '--resolve-to',
      '127.0.0.1',
      '--port',
      String(scenario.httpsServer.port),
      '--dns-server',
      scenario.dnsServer.address,
      '--retries',
      '0',
    ]);
    expect(result.exitCode).toBe(EXIT_CODES.thresholdViolated);
    expect(result.errorOutput).toContain('agent readiness level 0 is below 1');
  });
});

describe('TLS probes under connection resets', () => {
  it('reports unknown instead of unsupported when probe connections are reset', async () => {
    const server = await startHttpsServer(
      { key: fixtures.leafKey, cert: fixtures.leafChain },
      (_request, response) => {
        response.end('ok');
      }
    );
    let connectionCount = 0;
    const proxy = net.createServer((client) => {
      connectionCount += 1;
      if (connectionCount > 1) {
        client.resetAndDestroy();
        return;
      }
      const upstream = net.connect(server.port, '127.0.0.1');
      client.pipe(upstream).pipe(client);
      client.on('error', () => undefined);
      upstream.on('error', () => undefined);
    });
    await new Promise<void>((resolve) => proxy.listen(0, '127.0.0.1', resolve));
    closers.push(server.close, () => {
      proxy.close();
    });
    const { tls, postQuantum, findings } = await fetchDomainInfo('example.test', {
      sections: ['tls'],
      resolveTo: '127.0.0.1',
      ports: { https: (proxy.address() as net.AddressInfo).port },
      retries: 0,
      timeout: 4000,
    });
    expect(tls?.supportedProtocols).toEqual({
      TLSv1: null,
      'TLSv1.1': null,
      'TLSv1.2': null,
      'TLSv1.3': true,
    });
    expect(tls?.postQuantumProbe.tested).toBe(false);
    expect(postQuantum?.status).toBe('unknown');
    const findingIdentifiers = findings.map((finding) => finding.id);
    expect(findingIdentifiers).not.toContain('tls.no-tls13');
    expect(findingIdentifiers).not.toContain('pq.key-exchange-classical');
  });
});

describe('DNS robustness', () => {
  it('reports names that do not exist', async () => {
    const scenario = await useScenario();
    const info = await fetchDomainInfo('missing.example.test', {
      ...scenario.options,
      sections: ['dns'],
    });
    expect(info.dns?.exists).toBe(false);
    expect(info.findings.map((finding) => finding.id)).toEqual(['dns.nonexistent']);
    expect(info.score.grade).toBe('D');
    const existing = await fetchDomainInfo('example.test', {
      ...scenario.options,
      sections: ['dns'],
    });
    expect(existing.dns?.exists).toBe(true);
  });

  it('gives up on a silent resolver within a small multiple of the timeout', async () => {
    const silentSocket = dgram.createSocket('udp4');
    await new Promise<void>((resolve) => silentSocket.bind(0, '127.0.0.1', resolve));
    closers.push(() => {
      silentSocket.close();
    });
    const startedAt = performance.now();
    const info = await fetchDomainInfo('a.b.c.example.test', {
      sections: ['dns'],
      dnsServers: [`127.0.0.1:${silentSocket.address().port}`],
      timeout: 900,
      retries: 0,
    });
    expect(info.dns).toBeNull();
    expect(info.errors[0]?.section).toBe('dns');
    expect(info.findings.map((finding) => finding.id)).toEqual(['dns.unavailable']);
    expect(performance.now() - startedAt).toBeLessThan(3500);
  });

  it('ignores datagrams that do not answer the question', async () => {
    const spoofingSocket = dgram.createSocket('udp4');
    spoofingSocket.on('message', (query, remote) => {
      const header = Buffer.alloc(12);
      query.copy(header, 0, 0, 2);
      header.writeUInt16BE(0x8180, 2);
      spoofingSocket.send(header, remote.port, remote.address);
    });
    await new Promise<void>((resolve) => spoofingSocket.bind(0, '127.0.0.1', resolve));
    closers.push(() => {
      spoofingSocket.close();
    });
    await expect(
      queryDnsRecords([`127.0.0.1:${spoofingSocket.address().port}`], 'example.test', 43, {
        timeout: 300,
        signal: undefined,
      })
    ).rejects.toMatchObject({ code: 'TIMEOUT' });
  });
});

describe('HTTP robustness', () => {
  it('uses the first Strict-Transport-Security header when it is sent twice', () => {
    const merged = 'max-age=31536000, max-age=0; includeSubDomains';
    expect(
      readSecurityHeaders({ 'strict-transport-security': merged }).strictTransportSecurity
    ).toMatchObject({ maxAge: 31536000, includeSubDomains: false });
    expect(
      readSecurityHeaders(
        { 'strict-transport-security': merged },
        { 'strict-transport-security': ['max-age=600; preload', 'max-age=0'] }
      ).strictTransportSecurity
    ).toMatchObject({ maxAge: 600, preload: true });
  });

  it('does not forward custom headers to another origin', async () => {
    const receivedHeaders: Record<string, string | undefined>[] = [];
    const otherOrigin = await startHttpServer((request, response) => {
      receivedHeaders.push({
        authorization: request.headers.authorization,
        userAgent: request.headers['user-agent'],
      });
      response.end('ok');
    });
    const scenario = await useScenario({
      httpsHandler: (_request, response) => {
        response.writeHead(302, { location: `http://127.0.0.1:${otherOrigin.port}/` });
        response.end();
      },
    });
    closers.push(otherOrigin.close);
    const info = await fetchDomainInfo('example.test', {
      ...scenario.options,
      sections: ['http'],
      headers: { authorization: 'Bearer secret' },
      userAgent: 'hardening-test',
    });
    expect(info.http?.finalUrl).toBe(`http://127.0.0.1:${otherOrigin.port}/`);
    expect(receivedHeaders).toEqual([{ authorization: undefined, userAgent: 'hardening-test' }]);
  });

  it('applies the timeout to servers that accept the connection and stay silent', async () => {
    const silentServer = net.createServer(() => undefined);
    await new Promise<void>((resolve) => silentServer.listen(0, '127.0.0.1', resolve));
    closers.push(() => {
      silentServer.close();
    });
    const port = (silentServer.address() as net.AddressInfo).port;
    const startedAt = performance.now();
    const info = await fetchDomainInfo('example.test', {
      sections: ['http', 'agent'],
      resolveTo: '127.0.0.1',
      ports: { https: port, http: port },
      timeout: 500,
      retries: 0,
    });
    expect(info.errors.map((error) => error.section).sort()).toEqual(['agent', 'http']);
    expect(performance.now() - startedAt).toBeLessThan(2500);
  });
});

describe('WHOIS robustness', () => {
  const domain = parseDomain('example.co.uk');
  const options = { now: new Date('2027-01-01T00:00:00Z'), includeRaw: false };
  const NOMINET_RESPONSE = [
    '',
    '    Domain name:',
    '        example.co.uk',
    '',
    '    Registrar:',
    '        Example Registrar Ltd [Tag = EXAMPLE]',
    '        URL: https://registrar.example',
    '',
    '    Relevant dates:',
    '        Registered on: 10-Aug-1996',
    '        Expiry date:  10-Aug-2027',
    '        Last updated:  09-Jul-2026',
    '',
    '    Registration status:',
    '        Registered until expiry date.',
    '',
    '    Name servers:',
    '        ns1.example.net  2001:db8::1',
    '        ns2.example.net',
    '',
    '    WHOIS lookup made at 10:00:00 21-Dec-2026',
    '',
  ].join('\r\n');

  it('parses block layouts with values on the following lines', () => {
    const registration = parseWhoisResponse(NOMINET_RESPONSE, domain, 'whois.nic.uk', options);
    expect(registration).toMatchObject({
      registrar: 'Example Registrar Ltd',
      createdAt: '1996-08-10T00:00:00.000Z',
      expiresAt: '2027-08-10T00:00:00.000Z',
      updatedAt: '2026-07-09T00:00:00.000Z',
      statuses: ['Registered'],
      nameServers: ['ns1.example.net', 'ns2.example.net'],
    });
  });

  it('parses bracket layouts', () => {
    const fields = parseWhoisFields('[Domain Name]  EXAMPLE.JP\n[Expires on]  2027/05/31\n');
    expect(fields.get('expires on')).toEqual(['2027/05/31']);
  });

  it('reads timestamps without a zone as UTC on every machine', () => {
    expect(parseWhoisDate('2026-03-17 23:48:36')).toBe('2026-03-17T23:48:36.000Z');
    expect(parseWhoisDate('2026-03-17T23:48:36')).toBe('2026-03-17T23:48:36.000Z');
    expect(parseWhoisDate('19980101 #12345')).toBe('1998-01-01T00:00:00.000Z');
  });

  it('accepts IPv6 servers and rejects invalid ports', () => {
    expect(parseWhoisServer('::1')).toEqual({ host: '::1', port: 43 });
    expect(parseWhoisServer('[::1]:4343')).toEqual({ host: '::1', port: 4343 });
    expect(() => parseWhoisServer('whois.example.test:99999')).toThrow(/Invalid WHOIS server/);
    expect(() => parseWhoisServer('whois.example.test:0')).toThrow(/Invalid WHOIS server/);
  });

  async function lookUp(response: string): Promise<DomainInfo> {
    const whoisServer = await startWhoisServer(() => response);
    closers.push(whoisServer.close);
    return fetchDomainInfo('example.test', {
      sections: ['registration'],
      registrationSource: 'whois',
      whoisServer: `127.0.0.1:${whoisServer.port}`,
      retries: 0,
      cache: false,
      timeout: 3000,
    });
  }

  it.each([
    '   No match for "example.test".\r\n',
    '%% NOT FOUND\r\n',
    'No match!!\r\n',
    'example.test is free\r\n',
    '% No match for example.test\r\n',
    'No information available about domain name example.test in the Registry NASK database.\r\n',
  ])('recognizes the not found answer %j', async (response) => {
    const info = await lookUp(response);
    expect(info.errors[0]).toMatchObject({ section: 'registration', code: 'NOT_FOUND' });
  });

  it('reports rate limiting and unparseable answers as errors', async () => {
    const limited = await lookUp(
      '% Error: 55000000002 Connection refused; access control limit exceeded\r\n'
    );
    expect(limited.registration).toBeNull();
    expect(limited.errors[0]).toMatchObject({ section: 'registration', code: 'RATE_LIMITED' });
    expect(limited.findings.map((finding) => finding.id)).toEqual(['registration.unavailable']);
    expect(limited.score.value).toBe(100);
    const unparseable = await lookUp('Welcome to the registry.\r\n');
    expect(unparseable.errors[0]).toMatchObject({ code: 'PROTOCOL_ERROR' });
  });
});

describe('audit refinements', () => {
  const certificate = (validFrom: string, validTo: string): CertificateInfo =>
    ({ validFrom, validTo }) as CertificateInfo;

  it('scales certificate expiry warnings with the certificate lifetime', () => {
    expect(
      certificateExpiryThresholds(certificate('2026-01-01T00:00:00Z', '2026-04-01T00:00:00Z'))
    ).toEqual({ mediumDays: 30, highDays: 14 });
    expect(
      certificateExpiryThresholds(certificate('2026-01-01T00:00:00Z', '2026-02-15T00:00:00Z'))
    ).toEqual({ mediumDays: 15, highDays: 7 });
    expect(
      certificateExpiryThresholds(certificate('2026-01-01T00:00:00Z', '2026-01-07T00:00:00Z'))
    ).toEqual({ mediumDays: 2, highDays: 1 });
    expect(certificateExpiryThresholds(certificate('invalid', 'invalid'))).toEqual({
      mediumDays: 30,
      highDays: 14,
    });
  });

  function auditEmail(dmarc: Partial<EmailInfo['dmarc']>): string[] {
    const email: EmailInfo = {
      domain: 'mail.example.test',
      mx: [],
      nullMx: false,
      spf: {
        record: 'v=spf1 -all',
        recordCount: 1,
        allQualifier: '-',
        includes: [],
        redirect: null,
      },
      dmarc: {
        record: 'v=DMARC1; p=reject',
        foundAt: '_dmarc.mail.example.test',
        policy: 'reject',
        subdomainPolicy: null,
        percentage: null,
        aggregateReportUris: [],
        ...dmarc,
      },
      dkim: [],
      mtaSts: { record: null, id: null },
      tlsReporting: { record: null },
    };
    return auditDomain({
      tls: null,
      http: null,
      dns: null,
      email,
      registration: null,
      postQuantum: null,
    }).map((finding) => finding.id);
  }

  it('evaluates the effective DMARC policy', () => {
    expect(auditEmail({})).toEqual([]);
    expect(auditEmail({ foundAt: '_dmarc.example.test', subdomainPolicy: 'none' })).toEqual([
      'email.dmarc-policy-none',
    ]);
    expect(auditEmail({ subdomainPolicy: 'none' })).toEqual([]);
    expect(auditEmail({ percentage: 20 })).toEqual(['email.dmarc-partial']);
    expect(auditEmail({ policy: null })).toEqual(['email.dmarc-invalid']);
  });

  it('does not call unknown certificate algorithms classical', async () => {
    const scenario = await useScenario();
    const info = await fetchDomainInfo('example.test', { ...scenario.options, sections: ['tls'] });
    if (info.tls === null) {
      throw new Error('fixture lookup failed');
    }
    const unknownAlgorithm = { algorithm: 'Unknown (1.2.3.4)', oid: '1.2.3.4', quantumSafe: false };
    const tls = structuredClone(info.tls);
    tls.chain = tls.chain.map((entry) => ({
      ...entry,
      publicKey: { ...entry.publicKey, ...unknownAlgorithm },
    }));
    const assessment = assessPostQuantum(tls, null);
    expect(assessment.authentication.status).toBe('unknown');
    expect(assessment.notices.map((notice) => notice.id)).not.toContain('pq.certificate-classical');
  });
});

describe('report output safety', () => {
  it('removes terminal control sequences and escapes Markdown from remote values', async () => {
    const scenario = await useScenario({
      httpsHandler: (_request, response) => {
        response.writeHead(200, { server: 'evil|<img src=x>[link](http://evil.test)' });
        response.end('ok');
      },
      whoisResponse: [
        'Domain Name: EXAMPLE.TEST',
        `Registrar: Bad${String.fromCharCode(27)}[2K${String.fromCharCode(7)}Registrar`,
        'Registry Expiry Date: 2030-03-01T10:00:00Z',
        '',
      ].join('\r\n'),
    });
    const info = await fetchDomainInfo('example.test', {
      ...scenario.options,
      sections: ['http', 'registration'],
    });
    expect(info.registration?.registrar).toContain(String.fromCharCode(27));
    const text = formatReport(info);
    expect(text).not.toContain(String.fromCharCode(27));
    expect(text).not.toContain(String.fromCharCode(7));
    expect(text).toContain('Bad [2K Registrar');
    const markdown = formatReport(info, 'markdown');
    expect(markdown).toContain('evil\\|\\<img src=x\\>\\[link\\](http://evil.test)');
    expect(markdown).not.toContain(String.fromCharCode(27));
    expect(JSON.parse(formatReport(info, 'json'))).toMatchObject({
      registration: { registrar: info.registration?.registrar },
    });
  });
});
