import { afterEach, describe, expect, it } from 'vitest';
import type * as http from 'node:http';
import { parseStrictTransportSecurity, readSecurityHeaders } from '../src/http.js';
import { fetchDomainInfo, type FetchOptions } from '../src/index.js';
import { fixtures } from './helpers/fixtures.js';
import { SECURE_HEADERS } from './helpers/scenario.js';
import { startHttpServer, startHttpsServer, type RunningServer } from './helpers/servers.js';

describe('header parsing', () => {
  it('parses Strict-Transport-Security', () => {
    expect(parseStrictTransportSecurity('max-age=31536000; includeSubDomains; preload')).toEqual({
      raw: 'max-age=31536000; includeSubDomains; preload',
      maxAge: 31536000,
      includeSubDomains: true,
      preload: true,
    });
    expect(parseStrictTransportSecurity('MAX-AGE="600"')).toMatchObject({
      maxAge: 600,
      includeSubDomains: false,
    });
    expect(parseStrictTransportSecurity('includeSubDomains').maxAge).toBeNull();
  });

  it('collects security headers', () => {
    const headers = readSecurityHeaders({
      'x-frame-options': 'DENY',
      'referrer-policy': 'no-referrer',
    });
    expect(headers.xFrameOptions).toBe('DENY');
    expect(headers.referrerPolicy).toBe('no-referrer');
    expect(headers.strictTransportSecurity).toBeNull();
    expect(headers.contentSecurityPolicy).toBeNull();
  });
});

describe('HTTP inspection', () => {
  const servers: RunningServer[] = [];

  async function start(
    httpsHandler: (port: number) => http.RequestListener,
    httpHandler?: http.RequestListener
  ): Promise<FetchOptions> {
    let httpsPort = 0;
    const httpsServer = await startHttpsServer(
      { key: fixtures.leafKey, cert: fixtures.leafChain },
      (request, response) => {
        httpsHandler(httpsPort)(request, response);
      }
    );
    httpsPort = httpsServer.port;
    servers.push(httpsServer);
    const options: FetchOptions = {
      sections: ['http'],
      resolveTo: '127.0.0.1',
      ports: { https: httpsServer.port, http: 1 },
      timeout: 4000,
      retries: 0,
    };
    if (httpHandler !== undefined) {
      const httpServer = await startHttpServer(httpHandler);
      servers.push(httpServer);
      options.ports = { https: httpsServer.port, http: httpServer.port };
    }
    return options;
  }

  afterEach(async () => {
    await Promise.all(servers.splice(0).map((server) => server.close()));
  });

  it('reads status, server and security headers', async () => {
    const options = await start(
      () => (_request, response) => {
        response.writeHead(200, {
          ...SECURE_HEADERS,
          'set-cookie': 'session=secret',
          'alt-svc': 'h3=":443"; ma=86400',
        });
        response.end('ok');
      },
      (_request, response) => {
        response.writeHead(308, { location: 'https://example.test/' });
        response.end();
      }
    );
    const { http: httpInfo, findings, errors } = await fetchDomainInfo('example.test', options);
    expect(errors).toEqual([]);
    expect(httpInfo?.status).toBe(200);
    expect(httpInfo?.server).toBe('fixture');
    expect(httpInfo?.redirects).toEqual([]);
    expect(httpInfo?.http3Advertised).toBe(true);
    expect(httpInfo?.headers['set-cookie']).toBeUndefined();
    expect(JSON.stringify(httpInfo)).not.toContain('secret');
    expect(httpInfo?.securityHeaders.strictTransportSecurity?.maxAge).toBe(31536000);
    expect(httpInfo?.plainHttp).toEqual({
      reachable: true,
      redirectsToHttps: true,
      status: 308,
      location: 'https://example.test/',
    });
    expect(findings).toEqual([]);
  });

  it('sends custom headers and a default user agent', async () => {
    const received: http.IncomingHttpHeaders[] = [];
    const options = await start(() => (request, response) => {
      received.push(request.headers);
      response.end('ok');
    });
    await fetchDomainInfo('example.test', { ...options, headers: { 'x-test': 'yes' } });
    expect(received[0]?.['x-test']).toBe('yes');
    expect(received[0]?.['user-agent']).toMatch(/^domain-info-fetcher\/\d+\.\d+\.\d+/);
    expect(received[0]?.host).toContain('example.test');
  });

  it('follows redirects and records every hop', async () => {
    const options = await start((port) => (request, response) => {
      if (request.url === '/') {
        response.writeHead(302, { location: '/login' });
        response.end();
      } else if (request.url === '/login') {
        response.writeHead(301, { location: `https://example.test:${port}/final` });
        response.end();
      } else {
        response.writeHead(200, SECURE_HEADERS);
        response.end('done');
      }
    });
    const { http: httpInfo } = await fetchDomainInfo('example.test', options);
    expect(httpInfo?.status).toBe(200);
    expect(httpInfo?.redirects.map((hop) => hop.status)).toEqual([302, 301]);
    expect(httpInfo?.finalUrl).toMatch(/\/final$/);
    expect(httpInfo?.plainHttp.reachable).toBe(false);
  });

  it('stops at the redirect limit and can leave redirects alone', async () => {
    const options = await start(() => (_request, response) => {
      response.writeHead(302, { location: '/loop' });
      response.end();
    });
    const limited = await fetchDomainInfo('example.test', { ...options, maxRedirects: 3 });
    expect(limited.http?.redirects).toHaveLength(3);
    expect(limited.http?.status).toBe(302);
    const untouched = await fetchDomainInfo('example.test', { ...options, followRedirects: false });
    expect(untouched.http?.redirects).toEqual([]);
    expect(untouched.http?.status).toBe(302);
  });

  it('reports missing headers, missing HTTPS redirect and version disclosure', async () => {
    const options = await start(
      () => (_request, response) => {
        response.writeHead(200, {
          server: 'nginx/1.18.0',
          'strict-transport-security': 'max-age=300',
        });
        response.end('ok');
      },
      (_request, response) => {
        response.writeHead(200);
        response.end('plain');
      }
    );
    const { findings, score } = await fetchDomainInfo('example.test', options);
    expect(findings.map((finding) => finding.id).sort()).toEqual(
      [
        'http.content-type-options-missing',
        'http.csp-missing',
        'http.frame-protection-missing',
        'http.hsts-short-max-age',
        'http.no-https-redirect',
        'http.referrer-policy-missing',
        'http.version-disclosure',
      ].sort()
    );
    expect(findings[0]?.severity).toBe('medium');
    expect(score).toEqual({ value: 78, grade: 'C' });
  });

  it('flags server errors and a missing HSTS header', async () => {
    const options = await start(() => (_request, response) => {
      response.writeHead(503);
      response.end();
    });
    const { findings } = await fetchDomainInfo('example.test', options);
    const identifiers = findings.map((finding) => finding.id);
    expect(identifiers).toContain('http.server-error');
    expect(identifiers).toContain('http.hsts-missing');
  });

  it('flags a downgrade to plain HTTP', async () => {
    const target = await startHttpServer((_request, response) => {
      response.end('insecure');
    });
    servers.push(target);
    const options = await start(() => (_request, response) => {
      response.writeHead(302, { location: `http://127.0.0.1:${target.port}/` });
      response.end();
    });
    const { http: httpInfo, findings } = await fetchDomainInfo('example.test', options);
    expect(httpInfo?.finalUrl).toBe(`http://127.0.0.1:${target.port}/`);
    expect(findings.map((finding) => finding.id)).toContain('http.downgrade-redirect');
  });

  it('records a timeout as a section error', async () => {
    const options = await start(() => () => undefined);
    const info = await fetchDomainInfo('example.test', { ...options, timeout: 200 });
    expect(info.http).toBeNull();
    expect(info.errors[0]).toMatchObject({ section: 'http', code: 'TIMEOUT' });
  });
});
