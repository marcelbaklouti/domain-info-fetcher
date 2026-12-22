import { toDomainInfoError } from './errors.js';
import {
  buildOrigin,
  isRedirectStatus,
  sendHttpRequest,
  sendWithRedirects,
} from './http-client.js';
import type { ResolvedOptions } from './options.js';
import type { HttpInfo, SecurityHeaders, StrictTransportSecurity } from './types.js';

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

function splitHeaderList(value: string): string[] {
  const items: string[] = [];
  let current = '';
  let quoted = false;
  for (const character of value) {
    if (character === '"') {
      quoted = !quoted;
    }
    if (character === ',' && !quoted) {
      items.push(current.trim());
      current = '';
    } else {
      current += character;
    }
  }
  items.push(current.trim());
  return items.filter((item) => item !== '');
}

export function readSecurityHeaders(
  headers: Record<string, string>,
  headerValues: Record<string, string[]> = {}
): SecurityHeaders {
  const firstStrictTransportSecurity =
    headerValues['strict-transport-security']?.[0] ?? headers['strict-transport-security'];
  const strictTransportSecurity =
    firstStrictTransportSecurity === undefined
      ? undefined
      : (splitHeaderList(firstStrictTransportSecurity)[0] ?? firstStrictTransportSecurity);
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

async function inspectPlainHttp(
  host: string,
  options: ResolvedOptions
): Promise<HttpInfo['plainHttp']> {
  try {
    const response = await sendHttpRequest({
      url: buildOrigin('http', host, options.httpPort),
      inspectedHost: host,
      transport: options,
      headers: options.headers,
    });
    const location = response.headers.location ?? null;
    const isRedirect = isRedirectStatus(response.status) && location !== null;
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

export async function inspectHttp(host: string, options: ResolvedOptions): Promise<HttpInfo> {
  const startedAt = performance.now();
  const initialUrl = buildOrigin('https', host, options.httpsPort);
  try {
    const [{ finalUrl, response, redirects }, plainHttp] = await Promise.all([
      sendWithRedirects({
        url: initialUrl,
        inspectedHost: host,
        transport: options,
        headers: options.headers,
        crossOriginHeaders: options.baseHeaders,
        followRedirects: options.followRedirects,
        maximumRedirects: options.maxRedirects,
      }),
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
      securityHeaders: readSecurityHeaders(response.headers, response.headerValues),
      http3Advertised: /\bh3(-\d+)?=/.test(response.headers['alt-svc'] ?? ''),
      plainHttp,
      responseTimeMs: Math.round(performance.now() - startedAt),
    };
  } catch (error) {
    throw toDomainInfoError(error, `HTTPS request to ${initialUrl.origin} failed`);
  }
}
