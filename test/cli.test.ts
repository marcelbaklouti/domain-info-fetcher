import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { parseCliArguments, UsageError } from '../src/cli-arguments.js';
import { EXIT_CODES, parseDomainList, runCli, type CliEnvironment } from '../src/cli-runner.js';
import { VERSION } from '../src/index.js';
import { startScenario, type Scenario } from './helpers/scenario.js';

const ANSI_PATTERN = new RegExp(String.fromCharCode(27));

interface CapturedRun {
  exitCode: number;
  output: string;
  errorOutput: string;
}

async function run(argv: string[], overrides: Partial<CliEnvironment> = {}): Promise<CapturedRun> {
  let output = '';
  let errorOutput = '';
  const exitCode = await runCli(argv, {
    writeOutput: (text) => {
      output += text;
    },
    writeError: (text) => {
      errorOutput += text;
    },
    readStandardInput: () => Promise.resolve(''),
    standardInputIsTerminal: true,
    standardOutputIsTerminal: false,
    environmentVariables: {},
    ...overrides,
  });
  return { exitCode, output, errorOutput };
}

describe('parseCliArguments', () => {
  it('uses sensible defaults', () => {
    const parsed = parseCliArguments(['example.com']);
    expect(parsed.domains).toEqual(['example.com']);
    expect(parsed.format).toBe('table');
    expect(parsed.fetchOptions.sections).toEqual([
      'tls',
      'http',
      'dns',
      'email',
      'registration',
      'agent',
    ]);
    expect(parsed.fetchOptions.probeProtocols).toBe(true);
    expect(parsed.fetchOptions.probePostQuantum).toBe(true);
    expect(parsed.color).toBeUndefined();
  });

  it('maps every option', () => {
    const parsed = parseCliArguments([
      'a.com',
      'b.com',
      '--only',
      'ssl,dns,whois',
      '--skip',
      'dns',
      '--format',
      'SARIF',
      '-o',
      'out.sarif',
      '-c',
      '3',
      '--timeout',
      '2500',
      '--retries',
      '2',
      '--dns-server',
      '1.1.1.1',
      '--dns-server',
      '9.9.9.9',
      '--resolve-to',
      '192.0.2.1',
      '--port',
      '8443',
      '--registration-source',
      'rdap',
      '--whois-server',
      'whois.example',
      '--rdap-url',
      'https://rdap.example/',
      '--dkim-selector',
      's1',
      '--raw',
      '--details',
      '-q',
      '--no-color',
      '--no-pq-probe',
      '--no-protocol-probe',
      '--fail-on',
      'high',
      '--min-score',
      '80',
      '--cert-days',
      '21',
      '--domain-days',
      '45',
    ]);
    expect(parsed.domains).toEqual(['a.com', 'b.com']);
    expect(parsed.format).toBe('sarif');
    expect(parsed.out).toBe('out.sarif');
    expect(parsed.color).toBe(false);
    expect(parsed.quiet).toBe(true);
    expect(parsed.details).toBe(true);
    expect(parsed.failOn).toBe('high');
    expect(parsed.minimumScore).toBe(80);
    expect(parsed.certificateDays).toBe(21);
    expect(parsed.domainDays).toBe(45);
    expect(parsed.fetchOptions).toEqual({
      sections: ['tls', 'registration'],
      timeout: 2500,
      retries: 2,
      concurrency: 3,
      ports: { https: 8443 },
      dnsServers: ['1.1.1.1', '9.9.9.9'],
      resolveTo: '192.0.2.1',
      registrationSource: 'rdap',
      whoisServer: 'whois.example',
      rdapBaseUrl: 'https://rdap.example/',
      dkimSelectors: ['s1'],
      includeRaw: true,
      probeProtocols: false,
      probePostQuantum: false,
    });
    expect(parsed.certificateAuthorityFiles).toEqual([]);
    const withAuthority = parseCliArguments(['a.com', '--ca', 'root.pem', '--http-port', '8080']);
    expect(withAuthority.certificateAuthorityFiles).toEqual(['root.pem']);
    expect(withAuthority.fetchOptions.ports).toEqual({ http: 8080 });
  });

  it('supports --json, --quick and the legacy --include/--exclude names', () => {
    expect(parseCliArguments(['a.com', '--json']).format).toBe('json');
    const quick = parseCliArguments(['a.com', '--quick']);
    expect(quick.fetchOptions.sections).toEqual(['tls', 'http', 'dns', 'email']);
    expect(quick.fetchOptions.probeProtocols).toBe(false);
    expect(
      parseCliArguments(['a.com', '--include', 'http', '--exclude', 'dns']).fetchOptions.sections
    ).toEqual(['http']);
  });

  it.each([
    [['--format', 'xml']],
    [['--only', 'bogus']],
    [['--only', 'dns', '--skip', 'dns']],
    [['--timeout', 'abc']],
    [['--timeout', '0']],
    [['--min-score', '101']],
    [['--fail-on', 'severe']],
    [['--registration-source', 'dns']],
    [['--unknown-flag']],
    [['--only']],
  ])('rejects %j', (argv) => {
    expect(() => parseCliArguments(['a.com', ...argv])).toThrow(UsageError);
  });
});

describe('parseDomainList', () => {
  it('ignores comments, blank lines and duplicates', () => {
    expect(
      parseDomainList(
        '# header\nexample.com\n\n  example.org  # inline\r\nexample.com\na.test, b.test;c.test\n'
      )
    ).toEqual(['example.com', 'example.org', 'a.test', 'b.test', 'c.test']);
  });
});

describe('runCli', () => {
  let scenario: Scenario;
  let temporaryDirectory: string;
  let networkArguments: string[];

  beforeAll(async () => {
    scenario = await startScenario({ tlsOptions: { ecdhCurve: 'X25519' } });
    temporaryDirectory = await mkdtemp(join(tmpdir(), 'domain-info-fetcher-'));
    networkArguments = [
      '--resolve-to',
      '127.0.0.1',
      '--port',
      String(scenario.httpsServer.port),
      '--dns-server',
      scenario.dnsServer.address,
      '--registration-source',
      'whois',
      '--whois-server',
      `127.0.0.1:${scenario.whoisServer.port}`,
      '--timeout',
      '3000',
      '--retries',
      '0',
    ];
  });

  afterAll(async () => {
    await scenario.close();
    await rm(temporaryDirectory, { recursive: true, force: true });
  });

  it('prints help and version', async () => {
    const help = await run(['--help']);
    expect(help.exitCode).toBe(EXIT_CODES.success);
    expect(help.output).toContain('Usage');
    expect(help.output).toContain('--fail-on');
    expect((await run([])).output).toContain('Usage');
    expect((await run(['--version'])).output).toBe(`${VERSION}\n`);
  });

  it('explains usage errors on stderr', async () => {
    const unknown = await run(['example.test', '--nope']);
    expect(unknown.exitCode).toBe(EXIT_CODES.usage);
    expect(unknown.output).toBe('');
    expect(unknown.errorOutput).toContain('--help');
    const noDomain = await run(['--quiet']);
    expect(noDomain.exitCode).toBe(EXIT_CODES.usage);
    expect(noDomain.errorOutput).toContain('No domain given');
    const missingFile = await run(['--file', join(temporaryDirectory, 'missing.txt')]);
    expect(missingFile.exitCode).toBe(EXIT_CODES.usage);
    expect(missingFile.errorOutput).toContain('Cannot read');
    const badAddress = await run(['example.test', '--resolve-to', 'nonsense']);
    expect(badAddress.exitCode).toBe(EXIT_CODES.usage);
  });

  it('prints a full report for one domain', async () => {
    const result = await run(['example.test', ...networkArguments]);
    expect(result.exitCode).toBe(EXIT_CODES.success);
    expect(result.errorOutput).toBe('');
    expect(result.output).toContain('TLS and certificate');
    expect(result.output).toContain('NOT post-quantum secure');
    expect(result.output).not.toMatch(ANSI_PATTERN);
  });

  it('colors terminal output and respects NO_COLOR and FORCE_COLOR', async () => {
    const quickArguments = ['example.test', ...networkArguments, '--only', 'dns'];
    expect((await run(quickArguments, { standardOutputIsTerminal: true })).output).toMatch(
      ANSI_PATTERN
    );
    expect(
      (
        await run(quickArguments, {
          standardOutputIsTerminal: true,
          environmentVariables: { NO_COLOR: '1' },
        })
      ).output
    ).not.toMatch(ANSI_PATTERN);
    expect(
      (await run(quickArguments, { environmentVariables: { FORCE_COLOR: '1' } })).output
    ).toMatch(ANSI_PATTERN);
    expect(
      (await run([...quickArguments, '--no-color'], { standardOutputIsTerminal: true })).output
    ).not.toMatch(ANSI_PATTERN);
  });

  it('trusts extra certificate authorities given with --ca', async () => {
    const authorityPath = new URL('./fixtures/root.crt', import.meta.url).pathname;
    const base = [
      'example.test',
      ...networkArguments,
      '--only',
      'tls,http',
      '--json',
      '--http-port',
    ];
    const trusted = await run([...base, String(scenario.httpServer.port), '--ca', authorityPath]);
    const parsed = JSON.parse(trusted.output) as {
      tls: { trusted: boolean };
      http: { plainHttp: { redirectsToHttps: boolean } };
    };
    expect(parsed.tls.trusted).toBe(true);
    expect(parsed.http.plainHttp.redirectsToHttps).toBe(true);
    const missing = await run([...base, '80', '--ca', '/nonexistent/root.pem']);
    expect(missing.exitCode).toBe(EXIT_CODES.usage);
  });

  it('writes JSON that can be parsed', async () => {
    const result = await run(['example.test', ...networkArguments, '--json', '--only', 'tls']);
    const parsed = JSON.parse(result.output) as { tls: { protocol: string }; dns: null };
    expect(parsed.tls.protocol).toBe('TLSv1.3');
    expect(parsed.dns).toBeNull();
  });

  it('reads domains from a file, shows progress and writes the report to a file', async () => {
    const listPath = join(temporaryDirectory, 'domains.txt');
    const reportPath = join(temporaryDirectory, 'report.csv');
    await writeFile(listPath, '# my domains\nexample.test\nwww.example.test\n');
    const result = await run([
      '--file',
      listPath,
      ...networkArguments,
      '--only',
      'dns',
      '--format',
      'csv',
      '--out',
      reportPath,
    ]);
    expect(result.exitCode).toBe(EXIT_CODES.success);
    expect(result.output).toBe('');
    expect(result.errorOutput).toContain('[2/2]');
    expect(result.errorOutput).toContain(`Report written to ${reportPath}`);
    const lines = (await readFile(reportPath, 'utf8')).trimEnd().split('\n');
    expect(lines).toHaveLength(3);
    expect(lines[1]?.startsWith('example.test,true')).toBe(true);
  });

  it('reads domains from standard input', async () => {
    const piped = await run([...networkArguments, '--only', 'dns', '--quiet'], {
      standardInputIsTerminal: false,
      readStandardInput: () => Promise.resolve('example.test\nwww.example.test\n'),
    });
    expect(piped.exitCode).toBe(EXIT_CODES.success);
    expect(piped.errorOutput).toBe('');
    expect(piped.output).toContain('2 succeeded, 0 failed');
    const explicit = await run(
      ['--file', '-', ...networkArguments, '--only', 'dns', '--format', 'ndjson', '-q'],
      {
        readStandardInput: () => Promise.resolve('example.test'),
      }
    );
    expect(explicit.output.trimEnd().split('\n')).toHaveLength(1);
  });

  it('returns exit code 1 when a domain cannot be checked', async () => {
    const invalid = await run([
      'example.test',
      'not_valid',
      ...networkArguments,
      '--only',
      'dns',
      '-q',
    ]);
    expect(invalid.exitCode).toBe(EXIT_CODES.lookupFailed);
    expect(invalid.output).toContain('Failed lookups');
    const unreachable = await run([
      'example.test',
      '--only',
      'tls',
      '--resolve-to',
      '127.0.0.1',
      '--port',
      '1',
      '--retries',
      '0',
    ]);
    expect(unreachable.exitCode).toBe(EXIT_CODES.lookupFailed);
    expect(unreachable.output).toContain('Could not be checked');
  });

  it('returns exit code 2 when thresholds are violated', async () => {
    const base = ['example.test', ...networkArguments, '-q'];
    const failOn = await run([...base, '--fail-on', 'medium']);
    expect(failOn.exitCode).toBe(EXIT_CODES.thresholdViolated);
    expect(failOn.errorOutput).toContain('pq.key-exchange-classical');
    expect((await run([...base, '--fail-on', 'critical'])).exitCode).toBe(EXIT_CODES.success);
    expect((await run([...base, '--min-score', '100'])).exitCode).toBe(
      EXIT_CODES.thresholdViolated
    );
    expect((await run([...base, '--min-score', '50'])).exitCode).toBe(EXIT_CODES.success);
    const certificate = await run([...base, '--cert-days', '40000']);
    expect(certificate.exitCode).toBe(EXIT_CODES.thresholdViolated);
    expect(certificate.errorOutput).toContain('certificate expires in');
    const registration = await run([...base, '--domain-days', '4000']);
    expect(registration.exitCode).toBe(EXIT_CODES.thresholdViolated);
    expect(registration.errorOutput).toContain('registration expires in');
    expect((await run([...base, '--cert-days', '30', '--domain-days', '30'])).exitCode).toBe(
      EXIT_CODES.success
    );
  });
});
