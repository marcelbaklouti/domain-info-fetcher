import { parseArgs } from 'node:util';
import { REPORT_FORMATS, type ReportFormat } from './report/index.js';
import {
  SECTIONS,
  SEVERITIES,
  type BatchOptions,
  type RegistrationSource,
  type Section,
  type Severity,
} from './types.js';

export class UsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UsageError';
  }
}

export interface CliArguments {
  domains: string[];
  file: string | undefined;
  format: ReportFormat;
  out: string | undefined;
  color: boolean | undefined;
  quiet: boolean;
  details: boolean;
  help: boolean;
  version: boolean;
  failOn: Severity | undefined;
  minimumScore: number | undefined;
  certificateDays: number | undefined;
  domainDays: number | undefined;
  minimumAgentLevel: number | undefined;
  fetchOptions: BatchOptions;
  certificateAuthorityFiles: string[];
}

export const HELP_TEXT = `domain-info-fetcher: check the health and security of any domain

Usage
  domain-info-fetcher <domain> [more domains] [options]
  domain-info-fetcher --file domains.txt [options]
  cat domains.txt | domain-info-fetcher [options]

What gets checked
  tls            Certificate, TLS versions, post-quantum readiness
  http           Status, redirects, security headers
  dns            A, AAAA, CNAME, MX, TXT, NS, SOA, CAA, HTTPS, DNSSEC
  email          SPF, DMARC, DKIM, MTA-STS
  registration   Registrar and expiry date (RDAP, WHOIS as fallback)
  agent          Agent readiness: robots.txt, AI bot rules, Markdown, MCP, OAuth, commerce

Choose what to check
  --only <list>            Only these checks, comma separated (example: --only tls,dns)
  --skip <list>            Everything except these checks
  --quick                  Fast run: no TLS version probes, no registration lookup,
                           no agent readiness check
  --no-protocol-probe      Do not test which TLS versions the server accepts
  --no-pq-probe            Do not test post-quantum key exchange

Input
  -f, --file <path>        Read domains from a file, one per line ("-" reads stdin)
  -c, --concurrency <n>    Domains checked in parallel (default 5)

Output
  --format <name>          table, json, ndjson, csv, markdown or sarif (default table)
  --json                   Same as --format json
  -o, --out <path>         Write the report to a file
  --details                Full report per domain when several domains are checked
  --raw                    Include certificate PEM and raw registration data
  -q, --quiet              No progress output
  --no-color               Plain text without colors

Fail the command (exit code 2) for monitoring and CI
  --fail-on <severity>     When a finding of this severity or higher exists
                           (info, low, medium, high, critical)
  --min-score <0-100>      When the score is below this value
  --cert-days <n>          When the certificate expires within n days
  --domain-days <n>        When the domain registration expires within n days
  --min-agent-level <0-5>  When the agent readiness level is below this value

Network
  --timeout <ms>           Timeout per network operation (default 10000)
  --retries <n>            Retries for temporary failures (default 1)
  --dns-server <ip>        DNS server to use, repeatable (example: --dns-server 1.1.1.1)
  --resolve-to <ip>        Connect to this IP address instead of the DNS result
  --port <n>               HTTPS port (default 443)
  --http-port <n>          Plain HTTP port for the redirect check (default 80)
  --ca <file>              Extra trusted CA certificate (PEM), repeatable
  --registration-source <name>   auto, rdap or whois (default auto)
  --whois-server <host>    WHOIS server to query
  --rdap-url <url>         RDAP server base URL to query
  --dkim-selector <name>   DKIM selector to look up, repeatable

Other
  -h, --help               Show this help
  -v, --version            Show the version

Exit codes
  0  everything checked, no threshold violated
  1  a domain or one of its checks could not be completed
  2  a threshold from --fail-on, --min-score, --cert-days, --domain-days or
     --min-agent-level was violated
  64 invalid command line

Examples
  domain-info-fetcher example.com
  domain-info-fetcher example.com --only tls
  domain-info-fetcher example.com example.org --format markdown --out report.md
  domain-info-fetcher example.com --only agent
  domain-info-fetcher --file domains.txt --cert-days 21 --fail-on high
`;

function parseInteger(
  name: string,
  value: string | undefined,
  minimum: number
): number | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (!/^\d+$/.test(value) || Number(value) < minimum) {
    throw new UsageError(`--${name} expects a whole number of at least ${minimum}, got "${value}"`);
  }
  return Number(value);
}

function parseSectionList(name: string, value: string | undefined): Section[] | undefined {
  if (value === undefined) {
    return undefined;
  }
  const aliases: Record<string, Section> = {
    ssl: 'tls',
    whois: 'registration',
    rdap: 'registration',
    server: 'http',
    agents: 'agent',
    'agent-ready': 'agent',
    'agent-readiness': 'agent',
  };
  const sections = value
    .split(',')
    .map((entry) => entry.trim().toLowerCase())
    .filter((entry) => entry !== '')
    .map((entry) => aliases[entry] ?? entry);
  for (const section of sections) {
    if (!(SECTIONS as readonly string[]).includes(section)) {
      throw new UsageError(
        `--${name}: unknown check "${section}". Choose from ${SECTIONS.join(', ')}`
      );
    }
  }
  if (sections.length === 0) {
    throw new UsageError(`--${name} expects at least one check`);
  }
  return [...new Set(sections)] as Section[];
}

function parseChoice<Choice extends string>(
  name: string,
  value: string | undefined,
  choices: readonly Choice[]
): Choice | undefined {
  if (value === undefined) {
    return undefined;
  }
  const normalized = value.toLowerCase();
  if (!(choices as readonly string[]).includes(normalized)) {
    throw new UsageError(`--${name} must be one of ${choices.join(', ')}, got "${value}"`);
  }
  return normalized as Choice;
}

export function parseCliArguments(argv: readonly string[]): CliArguments {
  let parsed;
  try {
    parsed = parseArgs({
      args: [...argv],
      allowPositionals: true,
      allowNegative: true,
      options: {
        file: { type: 'string', short: 'f' },
        concurrency: { type: 'string', short: 'c' },
        format: { type: 'string' },
        json: { type: 'boolean' },
        out: { type: 'string', short: 'o' },
        details: { type: 'boolean' },
        raw: { type: 'boolean' },
        quiet: { type: 'boolean', short: 'q' },
        color: { type: 'boolean' },
        only: { type: 'string' },
        include: { type: 'string' },
        skip: { type: 'string' },
        exclude: { type: 'string' },
        quick: { type: 'boolean' },
        'protocol-probe': { type: 'boolean' },
        'pq-probe': { type: 'boolean' },
        'fail-on': { type: 'string' },
        'min-score': { type: 'string' },
        'cert-days': { type: 'string' },
        'domain-days': { type: 'string' },
        'min-agent-level': { type: 'string' },
        timeout: { type: 'string' },
        retries: { type: 'string' },
        'dns-server': { type: 'string', multiple: true },
        'resolve-to': { type: 'string' },
        port: { type: 'string' },
        'http-port': { type: 'string' },
        ca: { type: 'string', multiple: true },
        'registration-source': { type: 'string' },
        'whois-server': { type: 'string' },
        'rdap-url': { type: 'string' },
        'dkim-selector': { type: 'string', multiple: true },
        help: { type: 'boolean', short: 'h' },
        version: { type: 'boolean', short: 'v' },
      },
    });
  } catch (error) {
    throw new UsageError(error instanceof Error ? error.message : String(error));
  }
  const { values, positionals } = parsed;
  const onlySections = parseSectionList('only', values.only ?? values.include);
  const skippedSections = parseSectionList('skip', values.skip ?? values.exclude) ?? [];
  if (values.quick === true) {
    skippedSections.push('registration', 'agent');
  }
  const sections = (onlySections ?? [...SECTIONS]).filter(
    (section) => !skippedSections.includes(section)
  );
  if (sections.length === 0) {
    throw new UsageError('The combination of --only and --skip leaves nothing to check');
  }
  const format =
    parseChoice('format', values.format, REPORT_FORMATS) ??
    (values.json === true ? 'json' : 'table');
  const minimumScore = parseInteger('min-score', values['min-score'], 0);
  if (minimumScore !== undefined && minimumScore > 100) {
    throw new UsageError('--min-score must be between 0 and 100');
  }
  const minimumAgentLevel = parseInteger('min-agent-level', values['min-agent-level'], 0);
  if (minimumAgentLevel !== undefined && minimumAgentLevel > 5) {
    throw new UsageError('--min-agent-level must be between 0 and 5');
  }
  const certificateDays = parseInteger('cert-days', values['cert-days'], 0);
  const domainDays = parseInteger('domain-days', values['domain-days'], 0);
  const requiredSections: [string, number | undefined, Section][] = [
    ['cert-days', certificateDays, 'tls'],
    ['domain-days', domainDays, 'registration'],
    ['min-agent-level', minimumAgentLevel, 'agent'],
  ];
  for (const [optionName, optionValue, section] of requiredSections) {
    if (optionValue !== undefined && !sections.includes(section)) {
      throw new UsageError(
        `--${optionName} needs the ${section} check, which is skipped by --only, --skip or --quick`
      );
    }
  }
  const timeout = parseInteger('timeout', values.timeout, 1);
  const retries = parseInteger('retries', values.retries, 0);
  const concurrency = parseInteger('concurrency', values.concurrency, 1);
  const port = parseInteger('port', values.port, 1);
  const httpPort = parseInteger('http-port', values['http-port'], 1);
  const registrationSource = parseChoice<RegistrationSource>(
    'registration-source',
    values['registration-source'],
    ['auto', 'rdap', 'whois']
  );
  const fetchOptions: BatchOptions = {
    sections,
    ...(timeout === undefined ? {} : { timeout }),
    ...(retries === undefined ? {} : { retries }),
    ...(concurrency === undefined ? {} : { concurrency }),
    ...(port === undefined && httpPort === undefined
      ? {}
      : {
          ports: {
            ...(port === undefined ? {} : { https: port }),
            ...(httpPort === undefined ? {} : { http: httpPort }),
          },
        }),
    ...(values['dns-server'] === undefined ? {} : { dnsServers: values['dns-server'] }),
    ...(values['resolve-to'] === undefined ? {} : { resolveTo: values['resolve-to'] }),
    ...(registrationSource === undefined ? {} : { registrationSource }),
    ...(values['whois-server'] === undefined ? {} : { whoisServer: values['whois-server'] }),
    ...(values['rdap-url'] === undefined ? {} : { rdapBaseUrl: values['rdap-url'] }),
    ...(values['dkim-selector'] === undefined ? {} : { dkimSelectors: values['dkim-selector'] }),
    ...(values.raw === true ? { includeRaw: true } : {}),
    probeProtocols: values.quick === true ? false : (values['protocol-probe'] ?? true),
    probePostQuantum: values['pq-probe'] ?? true,
  };
  return {
    domains: positionals,
    file: values.file,
    format,
    out: values.out,
    color: values.color,
    quiet: values.quiet === true,
    details: values.details === true,
    help: values.help === true,
    version: values.version === true,
    failOn: parseChoice('fail-on', values['fail-on'], SEVERITIES),
    minimumScore,
    certificateDays,
    domainDays,
    minimumAgentLevel,
    fetchOptions,
    certificateAuthorityFiles: values.ca ?? [],
  };
}
