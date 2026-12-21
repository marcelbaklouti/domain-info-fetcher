import * as http from 'node:http';
import * as https from 'node:https';
import type { LookupFunction } from 'node:net';
import { isIP } from 'node:net';
import { DomainInfoError, toDomainInfoError } from './errors.js';
import type { ResolvedOptions } from './options.js';
import type { HttpInfo, RedirectHop, SecurityHeaders, StrictTransportSecurity } from './types.js';

const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);
const OMITTED_RESPONSE_HEADERS = new Set(['set-cookie']);

interface ResponseSnapshot {
  status: number;
  statusText: string;
  httpVersion: string;
  headers: Record<string, string>;
}

function createFixedLookup(address: string): LookupFunction {
  const family = isIP(address);
  return (_hostname, lookupOptions, callback) => {
    if (typeof lookupOptions === 'object' && lookupOptions.all === true) {
      callback(null, [{ address, family }]);
      return;
    }
    callback(null, address, family);
  };
}

function flattenHeaders(headers: http.IncomingHttpHeaders): Record<string, string> {
  const flattened: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    if (value === undefined || OMITTED_RESPONSE_HEADERS.has(name)) {
      continue;
    }
    flattened[name] = Array.isArray(value) ? value.join(', ') : value;
  }
  return flattened;
}

function requestOnce(url: URL, host: string, options: ResolvedOptions): Promise<ResponseSnapshot> {
  return new Promise((resolve, reject) => {
    const targetsInspectedHost = url.hostname === host;
    const requestOptions: https.RequestOptions = {
      method: 'GET',
      headers: options.headers,
      agent: false,
      rejectUnauthorized: false,
      ...(options.signal === undefined ? {} : { signal: options.signal }),
      ...(targetsInspectedHost && options.resolveTo !== undefined
        ? { lookup: createFixedLookup(options.resolveTo) }
        : {}),
    };
    const transport = url.protocol === 'https:' ? https : http;
    const request = transport.request(url, requestOptions, (response) => {
      resolve({
        status: response.statusCode ?? 0,
        statusText: response.statusMessage ?? '',
        httpVersion: response.httpVersion,
        headers: flattenHeaders(response.headers),
      });
      response.destroy();
    });
    request.setTimeout(options.timeout, () => {
      request.destroy(
        new DomainInfoError(
          'TIMEOUT',
          `Request to ${url.origin} timed out after ${options.timeout} ms`
        )
      );
    });
    request.once('error', reject);
    request.end();
  });
}

export function parseStrictTransportSecurity(header: string): StrictTransportSecurity {
  const directives = header
    .split(';')
    .map((directive) => directive.trim().toLowerCase())
    .filter((directive) => directive !== '');
  let maxAge: number | null = null;
  for (const directive of directives) {
    const match = /^max-age\s*=\s*"?(\d+)"?$/.exec(directive);
    if (match?.[1] !== undefined) {
      maxAge = Number(match[1]);
    }
  }
  return {
    raw: header,
    maxAge,
    includeSubDomains: directives.includes('includesubdomains'),
    preload: directives.includes('preload'),
  };
}

export function readSecurityHeaders(headers: Record<string, string>): SecurityHeaders {
  const strictTransportSecurity = headers['strict-transport-security'];
  return {
    strictTransportSecurity:
      strictTransportSecurity === undefined
        ? null
        : parseStrictTransportSecurity(strictTransportSecurity),
    contentSecurityPolicy: headers['content-security-policy'] ?? null,
    contentSecurityPolicyReportOnly: headers['content-security-policy-report-only'] ?? null,
    xContentTypeOptions: headers['x-content-type-options'] ?? null,
    xFrameOptions: headers['x-frame-options'] ?? null,
    referrerPolicy: headers['referrer-policy'] ?? null,
    permissionsPolicy: headers['permissions-policy'] ?? null,
    crossOriginOpenerPolicy: headers['cross-origin-opener-policy'] ?? null,
    crossOriginResourcePolicy: headers['cross-origin-resource-policy'] ?? null,
  };
}

function buildOrigin(scheme: 'http' | 'https', host: string, port: number): URL {
  const defaultPort = scheme === 'https' ? 443 : 80;
  return new URL(`${scheme}://${host}${port === defaultPort ? '' : `:${port}`}/`);
}

async function inspectPlainHttp(
  host: string,
  options: ResolvedOptions
): Promise<HttpInfo['plainHttp']> {
  try {
    const response = await requestOnce(buildOrigin('http', host, options.httpPort), host, options);
    const location = response.headers.location ?? null;
    const isRedirect = REDIRECT_STATUS_CODES.has(response.status) && location !== null;
    return {
      reachable: true,
      redirectsToHttps: isRedirect && location.toLowerCase().startsWith('https://'),
      status: response.status,
      location,
    };
  } catch (error) {
    if (options.signal?.aborted === true) {
      throw toDomainInfoError(error, `HTTP request to ${host} was aborted`);
    }
    return { reachable: false, redirectsToHttps: null, status: null, location: null };
  }
}

async function followRedirects(
  host: string,
  options: ResolvedOptions
): Promise<{ finalUrl: URL; response: ResponseSnapshot; redirects: RedirectHop[] }> {
  const redirects: RedirectHop[] = [];
  let currentUrl = buildOrigin('https', host, options.httpsPort);
  for (;;) {
    const response = await requestOnce(currentUrl, host, options);
    const location = response.headers.location;
    const shouldFollow =
      options.followRedirects &&
      REDIRECT_STATUS_CODES.has(response.status) &&
      location !== undefined &&
      redirects.length < options.maxRedirects;
    if (!shouldFollow) {
      return { finalUrl: currentUrl, response, redirects };
    }
    let nextUrl: URL;
    try {
      nextUrl = new URL(location, currentUrl);
    } catch {
      return { finalUrl: currentUrl, response, redirects };
    }
    if (nextUrl.protocol !== 'https:' && nextUrl.protocol !== 'http:') {
      return { finalUrl: currentUrl, response, redirects };
    }
    redirects.push({ url: currentUrl.href, status: response.status, location: nextUrl.href });
    currentUrl = nextUrl;
  }
}

export async function inspectHttp(host: string, options: ResolvedOptions): Promise<HttpInfo> {
  const startedAt = performance.now();
  const initialUrl = buildOrigin('https', host, options.httpsPort);
  try {
    const [{ finalUrl, response, redirects }, plainHttp] = await Promise.all([
      followRedirects(host, options),
      inspectPlainHttp(host, options),
    ]);
    return {
      url: initialUrl.href,
      finalUrl: finalUrl.href,
      status: response.status,
      statusText: response.statusText,
      httpVersion: response.httpVersion,
      server: response.headers.server ?? null,
      poweredBy: response.headers['x-powered-by'] ?? null,
      redirects,
      headers: response.headers,
      securityHeaders: readSecurityHeaders(response.headers),
      http3Advertised: /\bh3(-\d+)?=/.test(response.headers['alt-svc'] ?? ''),
      plainHttp,
      responseTimeMs: Math.round(performance.now() - startedAt),
    };
  } catch (error) {
    throw toDomainInfoError(error, `HTTPS request to ${initialUrl.origin} failed`);
  }
}
