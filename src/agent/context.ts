import { readErrorMessage } from '../errors.js';
import { sendWithRedirects } from '../http-client.js';
import type { ResolvedOptions } from '../options.js';
import type { AgentCheckStatus, DomainName } from '../types.js';

const MAXIMUM_BODY_BYTES = 1048576;
const MAXIMUM_PARALLEL_REQUESTS = 6;

export interface FetchedResource {
  url: string;
  finalUrl: string;
  status: number;
  successful: boolean;
  contentType: string;
  headers: Record<string, string>;
  headerValues: Record<string, string[]>;
  body: string;
  error: string | null;
}

export interface CheckOutcome {
  status: AgentCheckStatus;
  message: string;
  evidence?: string | null;
  notes?: string[];
}

export interface AgentScanContext {
  origin: URL;
  host: string;
  domain: DomainName;
  options: ResolvedOptions;
  dnsServers: readonly string[];
  homepage: FetchedResource;
  fetch: (target: string, accept?: string) => Promise<FetchedResource>;
  fetchJson: (
    target: string,
    accept?: string
  ) => Promise<{ resource: FetchedResource; value: unknown }>;
}

export function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function asNonEmptyString(value: unknown): string | null {
  return typeof value === 'string' && value.trim() !== '' ? value : null;
}

export function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

export function describeFailure(resource: FetchedResource, name: string): CheckOutcome {
  if (resource.error !== null) {
    return {
      status: 'unable',
      message: `${name} could not be requested: ${resource.error}`,
      evidence: resource.url,
    };
  }
  return {
    status: 'fail',
    message: `${name} not found (HTTP ${resource.status})`,
    evidence: resource.url,
  };
}

function createLimiter(limit: number): <Result>(task: () => Promise<Result>) => Promise<Result> {
  let active = 0;
  const waiting: (() => void)[] = [];
  const release = (): void => {
    active -= 1;
    waiting.shift()?.();
  };
  return async (task) => {
    if (active >= limit) {
      await new Promise<void>((resolve) => {
        waiting.push(resolve);
      });
    }
    active += 1;
    try {
      return await task();
    } finally {
      release();
    }
  };
}

export function createResourceFetcher(
  host: string,
  options: ResolvedOptions
): (url: URL, accept?: string) => Promise<FetchedResource> {
  const limit = createLimiter(MAXIMUM_PARALLEL_REQUESTS);
  const pending = new Map<string, Promise<FetchedResource>>();
  const load = async (url: URL, accept: string): Promise<FetchedResource> => {
    const headers = { ...options.baseHeaders, accept };
    try {
      const { finalUrl, response } = await sendWithRedirects({
        url,
        inspectedHost: host,
        transport: options,
        headers,
        crossOriginHeaders: headers,
        followRedirects: options.followRedirects,
        maximumRedirects: options.maxRedirects,
        maximumBodyBytes: MAXIMUM_BODY_BYTES,
      });
      return {
        url: url.href,
        finalUrl: finalUrl.href,
        status: response.status,
        successful: response.status >= 200 && response.status < 300,
        contentType: (response.headers['content-type'] ?? '').toLowerCase(),
        headers: response.headers,
        headerValues: response.headerValues,
        body: response.body ?? '',
        error: null,
      };
    } catch (error) {
      if (options.signal?.aborted === true) {
        throw error;
      }
      return {
        url: url.href,
        finalUrl: url.href,
        status: 0,
        successful: false,
        contentType: '',
        headers: {},
        headerValues: {},
        body: '',
        error: readErrorMessage(error),
      };
    }
  };
  return (url, accept = '*/*') => {
    const cacheKey = `${accept} ${url.href}`;
    const existing = pending.get(cacheKey);
    if (existing !== undefined) {
      return existing;
    }
    const request = limit(() => load(url, accept));
    pending.set(cacheKey, request);
    return request;
  };
}

export function parseJson(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}
