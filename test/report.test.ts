import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  fetchMultipleDomainInfo,
  formatReport,
  type BatchReport,
  type DomainInfo,
} from '../src/index.js';
import { escapeCsvValue } from '../src/report/csv.js';
import { startScenario, type Scenario } from './helpers/scenario.js';

const ANSI_PATTERN = new RegExp(String.fromCharCode(27));

describe('formatReport', () => {
  let scenario: Scenario;
  let report: BatchReport;
  let info: DomainInfo;

  beforeAll(async () => {
    scenario = await startScenario({
      tlsOptions: { ecdhCurve: 'X25519' },
      httpsHandler: (_request, response) => {
        response.writeHead(200, { server: 'nginx/1.24.0' });
        response.end('ok');
      },
    });
    report = await fetchMultipleDomainInfo(['example.test', 'broken domain'], scenario.options);
    const first = report.results[0];
    if (first?.ok !== true) {
      throw new Error('fixture lookup failed');
    }
    info = first.info;
  });

  afterAll(async () => {
    await scenario.close();
  });

  it('renders a readable single domain report without colors by default', () => {
    const text = formatReport(info);
    expect(text).not.toMatch(ANSI_PATTERN);
    expect(text).toContain('example.test');
    expect(text).toMatch(/Grade [A-F] {2}\d+\/100/);
    for (const heading of [
      'TLS and certificate',
      'Post-quantum readiness',
      'HTTP',
      'DNS',
      'Email security (example.test)',
      'Registration',
      'Findings',
    ]) {
      expect(text).toContain(heading);
    }
    expect(text).toContain('NOTICE: Key exchange is not post-quantum secure');
    expect(text).toContain('How to migrate:');
    expect(text).toContain('post-quantum-migration.md');
    expect(text).toContain('Fixture Registrar Inc.');
  });

  it('adds colors on request', () => {
    expect(formatReport(info, 'table', { color: true })).toMatch(ANSI_PATTERN);
  });

  it('renders a summary table for several domains', () => {
    const text = formatReport(report);
    expect(text).toContain('Domain');
    expect(text).toContain('Post-quantum');
    expect(text).toContain('vulnerable');
    expect(text).toContain('Failed lookups');
    expect(text).toContain('broken domain');
    expect(text).toContain('1 succeeded, 1 failed');
    expect(text).not.toContain('TLS and certificate');
    expect(formatReport(report, 'table', { details: true })).toContain('TLS and certificate');
  });

  it('renders JSON for single and multiple domains', () => {
    const single = JSON.parse(formatReport(info, 'json')) as DomainInfo;
    expect(single.domain.ascii).toBe('example.test');
    const multiple = JSON.parse(formatReport(report, 'json')) as BatchReport;
    expect(multiple.summary.total).toBe(2);
    expect(multiple.results).toHaveLength(2);
    const fromArray = JSON.parse(formatReport(report.results, 'json')) as { results: unknown[] };
    expect(fromArray.results).toHaveLength(2);
  });

  it('renders NDJSON with one line per domain', () => {
    const lines = formatReport(report, 'ndjson').trimEnd().split('\n');
    expect(lines).toHaveLength(2);
    expect((JSON.parse(lines[1] ?? '{}') as { ok: boolean }).ok).toBe(false);
  });

  it('renders CSV with a stable header', () => {
    const [header = '', first = '', second = ''] = formatReport(report, 'csv')
      .trimEnd()
      .split('\n');
    const columns = header.split(',');
    expect(columns.slice(0, 5)).toEqual(['domain', 'ok', 'error', 'score', 'grade']);
    expect(columns).toContain('post_quantum_status');
    expect(first.startsWith('example.test,true,')).toBe(true);
    expect(first).toContain('vulnerable');
    expect(second.startsWith('broken domain,false,')).toBe(true);
  });

  it('protects CSV consumers from formulas and broken quoting', () => {
    expect(escapeCsvValue('=SUM(A1)')).toBe("'=SUM(A1)");
    expect(escapeCsvValue('@cmd')).toBe("'@cmd");
    expect(escapeCsvValue('a,"b"\nc')).toBe('"a,""b""\nc"');
    expect(escapeCsvValue(-5)).toBe('-5');
    expect(escapeCsvValue(null)).toBe('');
    expect(escapeCsvValue(true)).toBe('true');
  });

  it('renders Markdown', () => {
    const markdown = formatReport(report, 'markdown');
    expect(markdown).toContain('# Domain report');
    expect(markdown).toContain('## example.test');
    expect(markdown).toContain('### Post-quantum readiness');
    expect(markdown).toContain('| Severity | Finding | Recommendation |');
    expect(markdown).toContain('## broken domain');
    expect(markdown).toContain('Lookup failed');
  });

  it('renders valid SARIF 2.1.0', () => {
    const sarif = JSON.parse(formatReport(report, 'sarif')) as {
      version: string;
      runs: {
        tool: { driver: { name: string; rules: { id: string }[] } };
        results: { ruleId: string; level: string; message: { text: string } }[];
      }[];
    };
    expect(sarif.version).toBe('2.1.0');
    const [run] = sarif.runs;
    expect(run?.tool.driver.name).toBe('domain-info-fetcher');
    expect(run?.results.length).toBe(info.findings.length + 1);
    expect(run?.results.some((result) => result.ruleId === 'lookup.failed')).toBe(true);
    const ruleIdentifiers = new Set(run?.tool.driver.rules.map((rule) => rule.id));
    expect(run?.results.every((result) => ruleIdentifiers.has(result.ruleId))).toBe(true);
    expect(
      run?.results.every((result) => ['note', 'warning', 'error'].includes(result.level))
    ).toBe(true);
    expect(
      run?.results.some(
        (result) => result.ruleId === 'pq.key-exchange-classical' && result.level === 'warning'
      )
    ).toBe(true);
  });

  it('rejects unknown formats', () => {
    expect(() => formatReport(info, 'xml' as 'json')).toThrow('Unknown report format');
  });
});
