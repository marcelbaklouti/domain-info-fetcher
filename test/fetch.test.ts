import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  DomainInfoError,
  fetchDomainInfo,
  fetchMultipleDomainInfo,
  VERSION,
  type BatchProgress,
} from '../src/index.js';
import { startScenario, type Scenario } from './helpers/scenario.js';

describe('fetchDomainInfo', () => {
  let scenario: Scenario;

  beforeAll(async () => {
    scenario = await startScenario();
  });

  afterAll(async () => {
    await scenario.close();
  });

  it('returns a complete report for a healthy domain', async () => {
    const now = new Date('2027-01-01T00:00:00Z');
    const info = await fetchDomainInfo('https://Example.test/path', { ...scenario.options, now });
    expect(info.errors).toEqual([]);
    expect(info.domain.ascii).toBe('example.test');
    expect(info.fetchedAt).toBe('2027-01-01T00:00:00.000Z');
    expect(info.durationMs).toBeGreaterThanOrEqual(0);
    expect(info.tls?.trusted).toBe(true);
    expect(info.http?.status).toBe(200);
    expect(info.dns?.a).toEqual(['192.0.2.10']);
    expect(info.email?.dmarc.policy).toBe('reject');
    expect(info.registration?.registrar).toBe('Fixture Registrar Inc.');
    expect(info.postQuantum).not.toBeNull();
    expect(info.findings.every((finding) => finding.category === 'post-quantum')).toBe(true);
    expect(
      info.findings.filter((finding) => finding.severity !== 'info').length
    ).toBeLessThanOrEqual(1);
    expect(() => JSON.stringify(info)).not.toThrow();
  });

  it('only runs the requested sections', async () => {
    const info = await fetchDomainInfo('example.test', {
      ...scenario.options,
      sections: ['dns', 'email'],
    });
    expect(info.tls).toBeNull();
    expect(info.http).toBeNull();
    expect(info.registration).toBeNull();
    expect(info.postQuantum).toBeNull();
    expect(info.dns).not.toBeNull();
    expect(info.email).not.toBeNull();
    expect(info.errors).toEqual([]);
  });

  it('keeps successful sections when another section fails', async () => {
    const info = await fetchDomainInfo('example.test', {
      ...scenario.options,
      ports: { https: 1, http: 1 },
    });
    expect(info.tls).toBeNull();
    expect(info.http).toBeNull();
    expect(info.dns).not.toBeNull();
    expect(info.errors.map((error) => error.section).sort()).toEqual(['agent', 'http', 'tls']);
    expect(info.agent).toBeNull();
    expect(info.findings.map((finding) => finding.id)).not.toContain('http.unavailable');
    expect(info.findings[0]?.id).toBe('tls.unavailable');
  });

  it('rejects invalid input with typed errors', async () => {
    await expect(fetchDomainInfo('')).rejects.toMatchObject({
      code: 'INVALID_DOMAIN',
      message: 'Domain name cannot be empty',
    });
    await expect(fetchDomainInfo('invalid')).rejects.toMatchObject({ code: 'INVALID_DOMAIN' });
    await expect(fetchDomainInfo('example.test', { timeout: 0 })).rejects.toMatchObject({
      code: 'INVALID_OPTION',
    });
    await expect(fetchDomainInfo('example.test', { sections: [] })).rejects.toMatchObject({
      code: 'INVALID_OPTION',
    });
    await expect(
      fetchDomainInfo('example.test', { sections: ['bogus' as 'tls'] })
    ).rejects.toMatchObject({ code: 'INVALID_OPTION' });
    await expect(fetchDomainInfo('example.test', { resolveTo: 'not-an-ip' })).rejects.toMatchObject(
      { code: 'INVALID_OPTION' }
    );
    await expect(
      fetchDomainInfo('example.test', { registrationSource: 'dns' as 'auto' })
    ).rejects.toBeInstanceOf(DomainInfoError);
  });

  it('aborts in flight', async () => {
    const controller = new AbortController();
    const pending = fetchDomainInfo('example.test', {
      ...scenario.options,
      signal: controller.signal,
    });
    controller.abort();
    await expect(pending).rejects.toMatchObject({ code: 'ABORTED' });
  });
});

describe('fetchMultipleDomainInfo', () => {
  let scenario: Scenario;

  beforeAll(async () => {
    scenario = await startScenario();
  });

  afterAll(async () => {
    await scenario.close();
  });

  it('processes domains in input order and reports progress', async () => {
    const progress: BatchProgress[] = [];
    const report = await fetchMultipleDomainInfo(
      ['example.test', 'not a domain', 'www.example.test'],
      {
        ...scenario.options,
        sections: ['dns'],
        concurrency: 2,
        onProgress: (event) => progress.push(event),
      }
    );
    expect(report.results.map((result) => [result.domain, result.ok])).toEqual([
      ['example.test', true],
      ['not a domain', false],
      ['www.example.test', true],
    ]);
    const failed = report.results[1];
    expect(failed?.ok === false && failed.error.code).toBe('INVALID_DOMAIN');
    expect(progress.map((event) => event.completed).sort()).toEqual([1, 2, 3]);
    expect(progress.every((event) => event.total === 3)).toBe(true);
    expect(report.summary).toMatchObject({ total: 3, succeeded: 2, failed: 1, averageScore: 100 });
    expect(report.summary.findingsBySeverity).toEqual({
      info: 0,
      low: 0,
      medium: 0,
      high: 0,
      critical: 0,
    });
  });

  it('limits concurrency', async () => {
    let running = 0;
    let peak = 0;
    const { mapWithConcurrency } = await import('../src/async.js');
    const results = await mapWithConcurrency([1, 2, 3, 4, 5, 6], 2, async (value) => {
      running += 1;
      peak = Math.max(peak, running);
      await new Promise((resolve) => setTimeout(resolve, 5));
      running -= 1;
      return value * 2;
    });
    expect(results).toEqual([2, 4, 6, 8, 10, 12]);
    expect(peak).toBe(2);
  });

  it('handles an empty list and validates options', async () => {
    const report = await fetchMultipleDomainInfo([]);
    expect(report.summary).toMatchObject({ total: 0, succeeded: 0, failed: 0, averageScore: null });
    await expect(
      fetchMultipleDomainInfo(['example.test'], { concurrency: 0 })
    ).rejects.toMatchObject({ code: 'INVALID_OPTION' });
    await expect(fetchMultipleDomainInfo(['example.test'], { timeout: -1 })).rejects.toMatchObject({
      code: 'INVALID_OPTION',
    });
  });

  it('rejects when aborted', async () => {
    const controller = new AbortController();
    controller.abort();
    await expect(
      fetchMultipleDomainInfo(['example.test'], { ...scenario.options, signal: controller.signal })
    ).rejects.toMatchObject({ code: 'ABORTED' });
  });
});

describe('retry', () => {
  it('retries transient failures and gives up on permanent ones', async () => {
    const { withRetry } = await import('../src/async.js');
    let attempts = 0;
    const result = await withRetry(
      () => {
        attempts += 1;
        if (attempts < 3) {
          return Promise.reject(new DomainInfoError('TIMEOUT', 'slow'));
        }
        return Promise.resolve('ok');
      },
      { retries: 3, retryDelay: 1, signal: undefined }
    );
    expect(result).toBe('ok');
    expect(attempts).toBe(3);
    let permanentAttempts = 0;
    await expect(
      withRetry(
        () => {
          permanentAttempts += 1;
          return Promise.reject(new DomainInfoError('NOT_FOUND', 'gone'));
        },
        { retries: 3, retryDelay: 1, signal: undefined }
      )
    ).rejects.toMatchObject({ code: 'NOT_FOUND' });
    expect(permanentAttempts).toBe(1);
  });
});

describe('package metadata', () => {
  it('exports the version from package.json', () => {
    const manifest = JSON.parse(
      readFileSync(new URL('../package.json', import.meta.url), 'utf8')
    ) as { version: string };
    expect(VERSION).toBe(manifest.version);
  });
});
