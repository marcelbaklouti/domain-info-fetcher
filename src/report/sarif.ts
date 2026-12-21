import { severityRank } from '../audit.js';
import type { BatchResult, Finding, Severity } from '../types.js';
import { REPOSITORY_URL, VERSION } from '../version.js';

const SARIF_LEVELS: Record<Severity, 'note' | 'warning' | 'error'> = {
  info: 'note',
  low: 'note',
  medium: 'warning',
  high: 'error',
  critical: 'error',
};

const SECURITY_SEVERITIES: Record<Severity, string> = {
  info: '0.0',
  low: '3.0',
  medium: '5.5',
  high: '8.0',
  critical: '9.5',
};

export function renderSarif(results: readonly BatchResult[]): string {
  const rules = new Map<string, Finding>();
  const sarifResults: unknown[] = [];
  for (const result of results) {
    if (!result.ok) {
      const finding: Finding = {
        id: 'lookup.failed',
        category: 'dns',
        severity: 'high',
        title: 'Domain could not be checked',
        detail: result.error.message,
        recommendation: 'Verify the domain name and run the check again.',
      };
      rules.set(finding.id, finding);
      sarifResults.push({
        ruleId: finding.id,
        level: SARIF_LEVELS[finding.severity],
        message: { text: `${result.domain}: ${result.error.message}` },
        locations: [{ logicalLocations: [{ name: result.domain, kind: 'resource' }] }],
        properties: { domain: result.domain, severity: finding.severity },
      });
      continue;
    }
    for (const finding of result.info.findings) {
      const knownRule = rules.get(finding.id);
      if (
        knownRule === undefined ||
        severityRank(finding.severity) > severityRank(knownRule.severity)
      ) {
        rules.set(finding.id, finding);
      }
      sarifResults.push({
        ruleId: finding.id,
        level: SARIF_LEVELS[finding.severity],
        message: { text: `${result.info.domain.ascii}: ${finding.detail}` },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: `https://${result.info.domain.ascii}/` },
            },
            logicalLocations: [{ name: result.info.domain.ascii, kind: 'resource' }],
          },
        ],
        properties: { domain: result.info.domain.ascii, severity: finding.severity },
      });
    }
  }
  const document = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'domain-info-fetcher',
            version: VERSION,
            informationUri: REPOSITORY_URL,
            rules: [...rules.values()].map((finding) => ({
              id: finding.id,
              name: finding.id,
              shortDescription: { text: finding.title },
              help: { text: finding.recommendation },
              defaultConfiguration: { level: SARIF_LEVELS[finding.severity] },
              properties: {
                category: finding.category,
                'security-severity': SECURITY_SEVERITIES[finding.severity],
              },
            })),
          },
        },
        results: sarifResults,
      },
    ],
  };
  return `${JSON.stringify(document, null, 2)}\n`;
}
