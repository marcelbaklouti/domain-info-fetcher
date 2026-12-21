import { readFile, writeFile } from 'node:fs/promises';
import { severityRank } from './audit.js';
import { HELP_TEXT, parseCliArguments, UsageError, type CliArguments } from './cli-arguments.js';
import { DomainInfoError } from './errors.js';
import { fetchMultipleDomainInfo } from './fetch.js';
import { formatReport } from './report/index.js';
import { createPainter } from './report/shared.js';
import type { BatchReport } from './types.js';
import { VERSION } from './version.js';

export const EXIT_CODES = {
  success: 0,
  lookupFailed: 1,
  thresholdViolated: 2,
  usage: 64,
} as const;

export interface CliEnvironment {
  writeOutput: (text: string) => void;
  writeError: (text: string) => void;
  readStandardInput: () => Promise<string>;
  standardInputIsTerminal: boolean;
  standardOutputIsTerminal: boolean;
  environmentVariables: Record<string, string | undefined>;
  signal?: AbortSignal;
}

export function parseDomainList(text: string): string[] {
  const domains = text
    .split(/\r?\n/)
    .map((line) => line.replace(/#.*$/, '').trim())
    .flatMap((line) => line.split(/[\s,;]+/))
    .filter((entry) => entry !== '');
  return [...new Set(domains)];
}

async function collectDomains(
  cliArguments: CliArguments,
  environment: CliEnvironment
): Promise<string[]> {
  const domains = [...cliArguments.domains];
  if (cliArguments.file === '-') {
    domains.push(...parseDomainList(await environment.readStandardInput()));
  } else if (cliArguments.file !== undefined) {
    try {
      domains.push(...parseDomainList(await readFile(cliArguments.file, 'utf8')));
    } catch (error) {
      throw new UsageError(
        `Cannot read ${cliArguments.file}: ${error instanceof Error ? error.message : String(error)}`
      );
    }
  } else if (domains.length === 0 && !environment.standardInputIsTerminal) {
    domains.push(...parseDomainList(await environment.readStandardInput()));
  }
  return [...new Set(domains)];
}

export function findThresholdViolations(report: BatchReport, cliArguments: CliArguments): string[] {
  const violations: string[] = [];
  for (const result of report.results) {
    if (!result.ok) {
      continue;
    }
    const { info } = result;
    const name = info.domain.ascii;
    if (cliArguments.failOn !== undefined) {
      const threshold = severityRank(cliArguments.failOn);
      const matching = info.findings.filter(
        (finding) => severityRank(finding.severity) >= threshold
      );
      if (matching.length > 0) {
        violations.push(
          `${name}: ${matching.length} finding(s) with severity ${cliArguments.failOn} or higher (${matching.map((finding) => finding.id).join(', ')})`
        );
      }
    }
    if (cliArguments.minimumScore !== undefined && info.score.value < cliArguments.minimumScore) {
      violations.push(`${name}: score ${info.score.value} is below ${cliArguments.minimumScore}`);
    }
    if (
      cliArguments.certificateDays !== undefined &&
      info.tls !== null &&
      info.tls.certificate.daysRemaining <= cliArguments.certificateDays
    ) {
      violations.push(
        `${name}: certificate expires in ${info.tls.certificate.daysRemaining} day(s)`
      );
    }
    if (
      cliArguments.domainDays !== undefined &&
      info.registration?.daysUntilExpiry !== null &&
      info.registration?.daysUntilExpiry !== undefined &&
      info.registration.daysUntilExpiry <= cliArguments.domainDays
    ) {
      violations.push(
        `${name}: registration expires in ${info.registration.daysUntilExpiry} day(s)`
      );
    }
    if (
      cliArguments.minimumAgentLevel !== undefined &&
      info.agent !== null &&
      info.agent.level < cliArguments.minimumAgentLevel
    ) {
      violations.push(
        `${name}: agent readiness level ${info.agent.level} is below ${cliArguments.minimumAgentLevel}`
      );
    }
  }
  return violations;
}

export function findIncompleteChecks(report: BatchReport, cliArguments: CliArguments): string[] {
  const incomplete: string[] = [];
  for (const result of report.results) {
    if (!result.ok) {
      incomplete.push(`${result.domain}: ${result.error.message}`);
      continue;
    }
    const { info } = result;
    for (const error of info.errors) {
      incomplete.push(`${info.domain.ascii}: ${error.section} check failed (${error.code})`);
    }
    const expiryUnknown =
      cliArguments.domainDays !== undefined &&
      info.registration !== null &&
      info.registration.daysUntilExpiry === null;
    if (expiryUnknown) {
      incomplete.push(
        `${info.domain.ascii}: the registry does not publish an expiry date, --domain-days could not be evaluated`
      );
    }
  }
  return incomplete;
}

function shouldUseColor(cliArguments: CliArguments, environment: CliEnvironment): boolean {
  if (cliArguments.color !== undefined) {
    return cliArguments.color;
  }
  const variables = environment.environmentVariables;
  if (variables.NO_COLOR !== undefined && variables.NO_COLOR !== '') {
    return false;
  }
  if (variables.FORCE_COLOR !== undefined && variables.FORCE_COLOR !== '0') {
    return true;
  }
  return cliArguments.out === undefined && environment.standardOutputIsTerminal;
}

export async function runCli(
  argv: readonly string[],
  environment: CliEnvironment
): Promise<number> {
  let cliArguments: CliArguments;
  let domains: string[];
  try {
    cliArguments = parseCliArguments(argv);
    const nothingRequested = argv.length === 0 && environment.standardInputIsTerminal;
    if (cliArguments.help || nothingRequested) {
      environment.writeOutput(HELP_TEXT);
      return EXIT_CODES.success;
    }
    if (cliArguments.version) {
      environment.writeOutput(`${VERSION}\n`);
      return EXIT_CODES.success;
    }
    domains = await collectDomains(cliArguments, environment);
    if (cliArguments.certificateAuthorityFiles.length > 0) {
      cliArguments.fetchOptions.ca = await Promise.all(
        cliArguments.certificateAuthorityFiles.map(async (path) => {
          try {
            return await readFile(path, 'utf8');
          } catch (error) {
            throw new UsageError(
              `Cannot read ${path}: ${error instanceof Error ? error.message : String(error)}`
            );
          }
        })
      );
    }
    if (domains.length === 0) {
      throw new UsageError('No domain given. Example: domain-info-fetcher example.com');
    }
  } catch (error) {
    if (error instanceof UsageError) {
      environment.writeError(
        `${error.message}\nRun "domain-info-fetcher --help" for all options.\n`
      );
      return EXIT_CODES.usage;
    }
    throw error;
  }
  const useColor = shouldUseColor(cliArguments, environment);
  const paint = createPainter(useColor && cliArguments.format === 'table');
  const showProgress = !cliArguments.quiet && domains.length > 1;
  let report: BatchReport;
  try {
    report = await fetchMultipleDomainInfo(domains, {
      ...cliArguments.fetchOptions,
      ...(environment.signal === undefined ? {} : { signal: environment.signal }),
      onProgress: ({ completed, total, domain, result }) => {
        if (showProgress) {
          environment.writeError(
            `[${completed}/${total}] ${result.ok ? 'done' : 'failed'}  ${domain}\n`
          );
        }
      },
    });
  } catch (error) {
    if (error instanceof DomainInfoError && error.code === 'INVALID_OPTION') {
      environment.writeError(`${error.message}\n`);
      return EXIT_CODES.usage;
    }
    throw error;
  }
  const [firstResult] = report.results;
  const singleInfo =
    report.results.length === 1 && firstResult?.ok === true ? firstResult.info : null;
  const reportText = formatReport(singleInfo ?? report, cliArguments.format, {
    color: useColor,
    details: cliArguments.details,
  });
  if (cliArguments.out === undefined) {
    environment.writeOutput(reportText);
  } else {
    await writeFile(cliArguments.out, reportText, 'utf8');
    if (!cliArguments.quiet) {
      environment.writeError(`Report written to ${cliArguments.out}\n`);
    }
  }
  const violations = findThresholdViolations(report, cliArguments);
  const incompleteChecks = findIncompleteChecks(report, cliArguments);
  if (incompleteChecks.length > 0 && !cliArguments.quiet) {
    environment.writeError(`${paint('yellow', 'Could not be completed:')}\n`);
    for (const incompleteCheck of incompleteChecks) {
      environment.writeError(`  ${incompleteCheck}\n`);
    }
  }
  if (violations.length > 0) {
    environment.writeError(`${paint('red', 'Threshold violated:')}\n`);
    for (const violation of violations) {
      environment.writeError(`  ${violation}\n`);
    }
    return EXIT_CODES.thresholdViolated;
  }
  return incompleteChecks.length > 0 ? EXIT_CODES.lookupFailed : EXIT_CODES.success;
}
