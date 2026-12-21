import type * as http from 'node:http';
import type * as tls from 'node:tls';
import type { FetchOptions } from '../../src/index.js';
import { fixtures } from './fixtures.js';
import {
  startDnsServer,
  startHttpServer,
  startHttpsServer,
  startWhoisServer,
  type DnsZone,
  type RunningServer,
} from './servers.js';

export const SECURE_HEADERS: Record<string, string> = {
  'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'permissions-policy': 'geolocation=()',
  server: 'fixture',
};

export function createHealthyZone(): DnsZone {
  return {
    'example.test': [
      { type: 'A', address: '192.0.2.10' },
      { type: 'AAAA', address: '2001:db8::10' },
      { type: 'NS', target: 'ns1.example.test' },
      { type: 'NS', target: 'ns2.example.test' },
      { type: 'MX', priority: 10, exchange: 'mail.example.test' },
      {
        type: 'SOA',
        primary: 'ns1.example.test',
        hostmaster: 'hostmaster.example.test',
        serial: 2026122101,
      },
      { type: 'TXT', chunks: ['v=spf1 include:_spf.example.test ', '-all'] },
      { type: 'TXT', chunks: ['site-verification=abc'] },
      { type: 'CAA', flags: 0, tag: 'issue', value: 'fixture-ca.test' },
      { type: 'DS', keyTag: 12345, algorithm: 13, digestType: 2, digest: 'ab'.repeat(32) },
      { type: 'DNSKEY', flags: 257, algorithm: 13, publicKey: 'AAAA' },
      { type: 'DNSKEY', flags: 256, algorithm: 13, publicKey: 'BBBB' },
      { type: 'HTTPS', priority: 1, target: '.', alpn: ['h3', 'h2'], ech: true },
    ],
    '_dmarc.example.test': [
      {
        type: 'TXT',
        chunks: ['v=DMARC1; p=reject; sp=quarantine; pct=100; rua=mailto:dmarc@example.test'],
      },
    ],
    '_mta-sts.example.test': [{ type: 'TXT', chunks: ['v=STSv1; id=20261221'] }],
    '_smtp._tls.example.test': [
      { type: 'TXT', chunks: ['v=TLSRPTv1; rua=mailto:tls@example.test'] },
    ],
    'default._domainkey.example.test': [
      {
        type: 'TXT',
        chunks: ['v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo='],
      },
    ],
    'www.example.test': [{ type: 'CNAME', target: 'example.test' }],
  };
}

export const WHOIS_RESPONSE = [
  '% Fixture WHOIS server',
  'Domain Name: EXAMPLE.TEST',
  'Registrar: Fixture Registrar Inc.',
  'Registrar IANA ID: 9999',
  'Registrar URL: https://registrar.example',
  'Registrar Abuse Contact Email: abuse@registrar.example',
  'Creation Date: 2015-03-01T10:00:00Z',
  'Updated Date: 2026-01-15T08:30:00Z',
  'Registry Expiry Date: 2030-03-01T10:00:00Z',
  'Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited',
  'Domain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited',
  'Registrant Organization: REDACTED FOR PRIVACY',
  'Registrant Country: DE',
  'Name Server: NS2.EXAMPLE.TEST',
  'Name Server: NS1.EXAMPLE.TEST',
  'DNSSEC: signedDelegation',
  '',
].join('\r\n');

export interface Scenario {
  options: FetchOptions;
  httpsServer: RunningServer;
  httpServer: RunningServer;
  dnsServer: Awaited<ReturnType<typeof startDnsServer>>;
  whoisServer: Awaited<ReturnType<typeof startWhoisServer>>;
  close: () => Promise<void>;
}

export interface ScenarioSetup {
  tlsOptions?: tls.TlsOptions;
  httpsHandler?: http.RequestListener;
  httpHandler?: http.RequestListener;
  zone?: DnsZone;
  whoisResponse?: string;
}

export async function startScenario(setup: ScenarioSetup = {}): Promise<Scenario> {
  const httpsServer = await startHttpsServer(
    { key: fixtures.leafKey, cert: fixtures.leafChain, ...setup.tlsOptions },
    setup.httpsHandler ??
      ((_request, response) => {
        response.writeHead(200, SECURE_HEADERS);
        response.end('ok');
      })
  );
  const httpServer = await startHttpServer(
    setup.httpHandler ??
      ((request, response) => {
        response.writeHead(301, { location: `https://${request.headers.host ?? 'example.test'}/` });
        response.end();
      })
  );
  const dnsServer = await startDnsServer(setup.zone ?? createHealthyZone());
  const whoisServer = await startWhoisServer(() => setup.whoisResponse ?? WHOIS_RESPONSE);
  return {
    httpsServer,
    httpServer,
    dnsServer,
    whoisServer,
    options: {
      resolveTo: '127.0.0.1',
      ports: { https: httpsServer.port, http: httpServer.port },
      dnsServers: [dnsServer.address],
      registrationSource: 'whois',
      whoisServer: `127.0.0.1:${whoisServer.port}`,
      ca: fixtures.rootCertificate,
      timeout: 4000,
      retries: 0,
      cache: false,
    },
    close: async () => {
      await Promise.all([
        httpsServer.close(),
        httpServer.close(),
        dnsServer.close(),
        whoisServer.close(),
      ]);
    },
  };
}
