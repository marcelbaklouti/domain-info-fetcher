import { mapWithConcurrency, throwIfAborted, withRetry } from './async.js';
import { auditDomain, calculateScore } from './audit.js';
import { inspectDns } from './dns.js';
import { parseDomain } from './domain.js';
import { inspectEmail } from './email.js';
import { DomainInfoError, toDomainInfoError } from './errors.js';
import { inspectHttp } from './http.js';
import { resolveOptions, type ResolvedOptions } from './options.js';
import { assessPostQuantum } from './post-quantum.js';
import { inspectRegistration } from './registration.js';
import { inspectTls } from './tls.js';
import {
  SEVERITIES,
  type BatchOptions,
  type BatchReport,
  type BatchResult,
  type DomainInfo,
  type FetchOptions,
  type Finding,
  type PostQuantumAssessment,
  type Section,
  type SectionError,
  type Severity,
  type TlsInfo,
} from './types.js';

const MAXIMUM_CONCURRENCY = 100;

async function runSection<Result>(
  section: Section,
  options: ResolvedOptions,
  errors: SectionError[],
  operation: () => Promise<Result>
): Promise<Result | null> {
  if (!options.sections.has(section)) {
    return null;
  }
  try {
    return await withRetry(operation, options);
  } catch (error) {
    const domainInfoError = toDomainInfoError(error, `${section} inspection failed`);
    if (domainInfoError.code === 'ABORTED') {
      throw domainInfoError;
    }
    errors.push({ section, code: domainInfoError.code, message: domainInfoError.message });
    return null;
  }
}

function describeFailedSections(errors: readonly SectionError[]): Finding[] {
  const tlsError = errors.find((error) => error.section === 'tls');
  if (tlsError === undefined) {
    return [];
  }
  return [
    {
      id: 'tls.unavailable',
      category: 'tls',
      severity: 'high',
      title: 'HTTPS endpoint could not be inspected',
      detail: tlsError.message,
      recommendation: 'Verify that the host serves HTTPS on the expected port and is reachable.',
    },
  ];
}

export async function fetchDomainInfo(
  domainInput: string,
  fetchOptions?: FetchOptions
): Promise<DomainInfo> {
  const startedAt = performance.now();
  const domain = parseDomain(domainInput);
  const options = resolveOptions(fetchOptions);
  throwIfAborted(options.signal);
  const errors: SectionError[] = [];
  const [tls, http, dns, email, registration] = await Promise.all([
    runSection('tls', options, errors, () => inspectTls(domain.ascii, options)),
    runSection('http', options, errors, () => inspectHttp(domain.ascii, options)),
    runSection('dns', options, errors, () => inspectDns(domain, options)),
    runSection('email', options, errors, () => inspectEmail(domain, options)),
    runSection('registration', options, errors, () => inspectRegistration(domain, options)),
  ]);
  throwIfAborted(options.signal);
  const postQuantum = tls === null ? null : assessPostQuantum(tls, dns);
  const findings = [
    ...describeFailedSections(errors),
    ...auditDomain({ tls, http, dns, email, registration, postQuantum }),
  ];
  return {
    domain,
    fetchedAt: options.now.toISOString(),
    durationMs: Math.round(performance.now() - startedAt),
    tls,
    http,
    dns,
    email,
    registration,
    postQuantum,
    findings,
    score: calculateScore(findings),
    errors,
  };
}

async function fetchTlsOnly(domainInput: string, fetchOptions?: FetchOptions): Promise<TlsInfo> {
  const info = await fetchDomainInfo(domainInput, { ...fetchOptions, sections: ['tls'] });
  if (info.tls === null) {
    const tlsError = info.errors.find((error) => error.section === 'tls');
    throw new DomainInfoError(
      (tlsError?.code as DomainInfoError['code'] | undefined) ?? 'UNKNOWN',
      tlsError?.message ?? `TLS inspection of ${domainInput} failed`
    );
  }
  return info.tls;
}

export async function checkCertificate(
  domainInput: string,
  fetchOptions?: FetchOptions
): Promise<TlsInfo> {
  return fetchTlsOnly(domainInput, {
    probeProtocols: false,
    probePostQuantum: false,
    ...fetchOptions,
  });
}

export async function checkPostQuantum(
  domainInput: string,
  fetchOptions?: FetchOptions
): Promise<PostQuantumAssessment> {
  const tls = await fetchTlsOnly(domainInput, {
    probeProtocols: false,
    ...fetchOptions,
    probePostQuantum: true,
  });
  return assessPostQuantum(tls, null);
}

function summarizeBatch(results: BatchResult[], durationMs: number): BatchReport['summary'] {
  const findingsBySeverity = Object.fromEntries(
    SEVERITIES.map((severity) => [severity, 0])
  ) as Record<Severity, number>;
  let scoreTotal = 0;
  let succeeded = 0;
  for (const result of results) {
    if (!result.ok) {
      continue;
    }
    succeeded += 1;
    scoreTotal += result.info.score.value;
    for (const finding of result.info.findings) {
      findingsBySeverity[finding.severity] += 1;
    }
  }
  return {
    total: results.length,
    succeeded,
    failed: results.length - succeeded,
    durationMs,
    findingsBySeverity,
    averageScore: succeeded === 0 ? null : Math.round(scoreTotal / succeeded),
  };
}

export async function fetchMultipleDomainInfo(
  domains: readonly string[],
  batchOptions: BatchOptions = {}
): Promise<BatchReport> {
  const { concurrency = 5, onProgress, ...fetchOptions } = batchOptions;
  if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > MAXIMUM_CONCURRENCY) {
    throw new DomainInfoError(
      'INVALID_OPTION',
      `Option "concurrency" must be an integer between 1 and ${MAXIMUM_CONCURRENCY}`
    );
  }
  resolveOptions(fetchOptions);
  const startedAt = performance.now();
  let completed = 0;
  const results = await mapWithConcurrency(domains, concurrency, async (domain) => {
    let result: BatchResult;
    try {
      result = { domain, ok: true, info: await fetchDomainInfo(domain, fetchOptions) };
    } catch (error) {
      const domainInfoError = toDomainInfoError(error, `Lookup of ${domain} failed`);
      result = {
        domain,
        ok: false,
        error: { code: domainInfoError.code, message: domainInfoError.message },
      };
    }
    completed += 1;
    onProgress?.({ completed, total: domains.length, domain, result });
    return result;
  });
  throwIfAborted(fetchOptions.signal);
  return { results, summary: summarizeBatch(results, Math.round(performance.now() - startedAt)) };
}
