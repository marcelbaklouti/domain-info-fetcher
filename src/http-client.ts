import * as http from 'node:http';
import * as https from 'node:https';
import type { LookupFunction } from 'node:net';
import { isIP } from 'node:net';
import { DomainInfoError } from './errors.js';
import type { RedirectHop } from './types.js';

const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);
const OMITTED_RESPONSE_HEADERS = new Set(['set-cookie']);

export interface HttpResponseSnapshot {
  url: string;
  status: number;
  statusText: string;
  httpVersion: string;
  headers: Record<string, string>;
  headerValues: Record<string, string[]>;
  body: string | null;
  bodyTruncated: boolean;
}

export interface HttpTransportOptions {
  timeout: number;
  signal: AbortSignal | undefined;
  resolveTo: string | undefined;
}

export interface HttpRequestParameters {
  url: URL;
  inspectedHost: string;
  transport: HttpTransportOptions;
  headers: Record<string, string>;
  maximumBodyBytes?: number;
}

export interface RedirectParameters extends HttpRequestParameters {
  followRedirects: boolean;
  maximumRedirects: number;
  crossOriginHeaders: Record<string, string>;
}

export interface RedirectedResponse {
  finalUrl: URL;
  response: HttpResponseSnapshot;
  redirects: RedirectHop[];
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

function readHeaders(response: http.IncomingMessage): {
  headers: Record<string, string>;
  headerValues: Record<string, string[]>;
} {
  const headers: Record<string, string> = {};
  const headerValues: Record<string, string[]> = {};
  for (const [name, values] of Object.entries(response.headersDistinct)) {
    if (values === undefined || OMITTED_RESPONSE_HEADERS.has(name)) {
      continue;
    }
    headerValues[name] = values;
    headers[name] = values.join(', ');
  }
  return { headers, headerValues };
}

export function sendHttpRequest(parameters: HttpRequestParameters): Promise<HttpResponseSnapshot> {
  const { url, inspectedHost, transport, headers } = parameters;
  const maximumBodyBytes = parameters.maximumBodyBytes ?? 0;
  return new Promise((resolve, reject) => {
    if (transport.signal?.aborted === true) {
      reject(new DomainInfoError('ABORTED', 'The operation was aborted'));
      return;
    }
    let settled = false;
    const settle = (action: () => void): void => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(deadline);
      transport.signal?.removeEventListener('abort', onAbort);
      action();
    };
    const targetsInspectedHost = url.hostname === inspectedHost;
    const requestOptions: https.RequestOptions = {
      method: 'GET',
      headers,
      agent: false,
      rejectUnauthorized: false,
      ...(targetsInspectedHost && transport.resolveTo !== undefined
        ? { lookup: createFixedLookup(transport.resolveTo) }
        : {}),
    };
    const client = url.protocol === 'https:' ? https : http;
    const request = client.request(url, requestOptions, (response) => {
      const snapshot: HttpResponseSnapshot = {
        url: url.href,
        status: response.statusCode ?? 0,
        statusText: response.statusMessage ?? '',
        httpVersion: response.httpVersion,
        ...readHeaders(response),
        body: null,
        bodyTruncated: false,
      };
      if (maximumBodyBytes === 0) {
        settle(() => {
          resolve(snapshot);
        });
        response.destroy();
        return;
      }
      const chunks: Buffer[] = [];
      let receivedBytes = 0;
      const finishBody = (): void => {
        settle(() => {
          snapshot.body = Buffer.concat(chunks).toString('utf8');
          resolve(snapshot);
        });
      };
      response.on('data', (chunk: Buffer) => {
        const remainingBytes = maximumBodyBytes - receivedBytes;
        if (chunk.length >= remainingBytes) {
          chunks.push(chunk.subarray(0, remainingBytes));
          snapshot.bodyTruncated = chunk.length > remainingBytes;
          finishBody();
          response.destroy();
          return;
        }
        receivedBytes += chunk.length;
        chunks.push(chunk);
      });
      response.once('end', finishBody);
      response.once('error', (error) => {
        settle(() => {
          reject(error);
        });
      });
      response.once('close', finishBody);
    });
    const onAbort = (): void => {
      request.destroy(new DomainInfoError('ABORTED', 'The operation was aborted'));
    };
    const deadline = setTimeout(() => {
      request.destroy(
        new DomainInfoError(
          'TIMEOUT',
          `Request to ${url.origin} timed out after ${transport.timeout} ms`
        )
      );
    }, transport.timeout);
    transport.signal?.addEventListener('abort', onAbort, { once: true });
    request.once('error', (error) => {
      settle(() => {
        reject(error);
      });
    });
    request.end();
  });
}

export function isRedirectStatus(status: number): boolean {
  return REDIRECT_STATUS_CODES.has(status);
}

function isSameOriginUpgrade(initialUrl: URL, nextUrl: URL): boolean {
  if (nextUrl.origin === initialUrl.origin) {
    return true;
  }
  return (
    initialUrl.protocol === 'http:' &&
    nextUrl.protocol === 'https:' &&
    nextUrl.hostname === initialUrl.hostname
  );
}

export async function sendWithRedirects(
  parameters: RedirectParameters
): Promise<RedirectedResponse> {
  const redirects: RedirectHop[] = [];
  const initialUrl = parameters.url;
  let currentUrl = initialUrl;
  for (;;) {
    const response = await sendHttpRequest({
      ...parameters,
      url: currentUrl,
      headers: isSameOriginUpgrade(initialUrl, currentUrl)
        ? parameters.headers
        : parameters.crossOriginHeaders,
    });
    const location = response.headers.location;
    const shouldFollow =
      parameters.followRedirects &&
      isRedirectStatus(response.status) &&
      location !== undefined &&
      redirects.length < parameters.maximumRedirects;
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

export function buildOrigin(scheme: 'http' | 'https', host: string, port: number): URL {
  const defaultPort = scheme === 'https' ? 443 : 80;
  return new URL(`${scheme}://${host}${port === defaultPort ? '' : `:${port}`}/`);
}
