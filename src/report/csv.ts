import type { BatchResult } from '../types.js';
import { countFindings } from './shared.js';

const CSV_COLUMNS = [
  'domain',
  'ok',
  'error',
  'score',
  'grade',
  'http_status',
  'server',
  'tls_protocol',
  'certificate_issuer',
  'certificate_valid_to',
  'certificate_days_remaining',
  'certificate_trusted',
  'post_quantum_status',
  'post_quantum_groups',
  'a_records',
  'aaaa_records',
  'name_servers',
  'dnssec',
  'spf',
  'dmarc_policy',
  'registrar',
  'domain_expires_at',
  'domain_days_until_expiry',
  'agent_level',
  'agent_level_name',
  'agent_checks_passed',
  'findings_critical',
  'findings_high',
  'findings_medium',
  'findings_low',
  'findings_info',
] as const;

type CsvColumn = (typeof CSV_COLUMNS)[number];

type CsvRow = Partial<Record<CsvColumn, string | number | boolean | null>>;

const FORMULA_TRIGGER_PATTERN = /^[=+\-@\t\r]/;

export function escapeCsvValue(value: string | number | boolean | null | undefined): string {
  if (value === null || value === undefined) {
    return '';
  }
  let text = String(value);
  if (typeof value === 'string' && FORMULA_TRIGGER_PATTERN.test(text)) {
    text = `'${text}`;
  }
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

function toRow(result: BatchResult): CsvRow {
  if (!result.ok) {
    return {
      domain: result.domain,
      ok: false,
      error: `${result.error.code}: ${result.error.message}`,
    };
  }
  const { info } = result;
  const counts = countFindings(info);
  return {
    domain: info.domain.ascii,
    ok: true,
    error: info.errors.map((error) => `${error.section}: ${error.code}`).join('; '),
    score: info.score.value,
    grade: info.score.grade,
    http_status: info.http?.status ?? null,
    server: info.http?.server ?? null,
    tls_protocol: info.tls?.protocol ?? null,
    certificate_issuer: info.tls?.certificate.issuerName ?? null,
    certificate_valid_to: info.tls?.certificate.validTo ?? null,
    certificate_days_remaining: info.tls?.certificate.daysRemaining ?? null,
    certificate_trusted: info.tls?.trusted ?? null,
    post_quantum_status: info.postQuantum?.status ?? null,
    post_quantum_groups: info.postQuantum?.keyExchange.supportedGroups.join(' ') ?? null,
    a_records: info.dns?.a.join(' ') ?? null,
    aaaa_records: info.dns?.aaaa.join(' ') ?? null,
    name_servers: info.dns?.ns.join(' ') ?? null,
    dnssec: info.dns?.dnssec.status ?? null,
    spf: info.email?.spf.record ?? null,
    dmarc_policy: info.email?.dmarc.policy ?? null,
    registrar: info.registration?.registrar ?? null,
    domain_expires_at: info.registration?.expiresAt ?? null,
    domain_days_until_expiry: info.registration?.daysUntilExpiry ?? null,
    agent_level: info.agent?.level ?? null,
    agent_level_name: info.agent?.levelName ?? null,
    agent_checks_passed: info.agent?.summary.pass ?? null,
    findings_critical: counts.critical,
    findings_high: counts.high,
    findings_medium: counts.medium,
    findings_low: counts.low,
    findings_info: counts.info,
  };
}

export function renderCsv(results: readonly BatchResult[]): string {
  const lines = [CSV_COLUMNS.join(',')];
  for (const result of results) {
    const row = toRow(result);
    lines.push(CSV_COLUMNS.map((column) => escapeCsvValue(row[column])).join(','));
  }
  return `${lines.join('\n')}\n`;
}
