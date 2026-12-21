import type { AgentCheckStatus, BatchResult, DomainInfo } from '../types.js';
import { formatDate, POST_QUANTUM_LABELS } from './shared.js';

const AGENT_STATUS_LABELS: Record<AgentCheckStatus, string> = {
  pass: 'ok',
  fail: 'missing',
  neutral: 'optional',
  unable: 'unknown',
};

function escapeCell(value: string): string {
  return value.replaceAll('\n', ' ');
}

function renderRows(rows: [string, string | null][]): string[] {
  const visibleRows = rows.filter((row): row is [string, string] => row[1] !== null);
  if (visibleRows.length === 0) {
    return [];
  }
  return [
    '| Item | Value |',
    '| --- | --- |',
    ...visibleRows.map(([label, value]) => `| ${escapeCell(label)} | ${escapeCell(value)} |`),
    '',
  ];
}

function renderDomain(info: DomainInfo): string[] {
  const lines = [`## ${info.domain.unicode}`, ''];
  lines.push(`**Score:** ${info.score.value}/100 (grade ${info.score.grade})`, '');
  if (info.tls !== null) {
    const { certificate } = info.tls;
    lines.push('### TLS', '');
    lines.push(
      ...renderRows([
        ['Protocol', `${info.tls.protocol ?? 'unknown'} (${info.tls.cipher.standardName})`],
        [
          'Certificate',
          `${certificate.commonName ?? 'unknown'}, issued by ${certificate.issuerName ?? 'unknown'}`,
        ],
        ['Valid until', `${formatDate(certificate.validTo)} (${certificate.daysRemaining} days)`],
        [
          'Key',
          `${certificate.publicKey.algorithm}${certificate.publicKey.curve === null ? '' : ` ${certificate.publicKey.curve}`}${certificate.publicKey.size === null ? '' : ` (${certificate.publicKey.size} bit)`}`,
        ],
        ['Trusted', info.tls.trusted ? 'yes' : `no (${info.tls.trustError ?? 'unknown'})`],
      ])
    );
  }
  if (info.postQuantum !== null) {
    lines.push('### Post-quantum readiness', '');
    lines.push(
      `**${POST_QUANTUM_LABELS[info.postQuantum.status]}**: ${info.postQuantum.summary}`,
      ''
    );
    for (const notice of info.postQuantum.notices) {
      lines.push(`- **${notice.title}** (${notice.severity}): ${notice.detail}`);
      for (const step of notice.migration) {
        lines.push(`  - ${step}`);
      }
    }
    lines.push('', `Migration guide: ${info.postQuantum.migrationGuideUrl}`, '');
  }
  if (info.http !== null) {
    lines.push('### HTTP', '');
    lines.push(
      ...renderRows([
        ['Status', `${info.http.status} ${info.http.statusText}`.trim()],
        ['Final URL', info.http.finalUrl],
        ['Server', info.http.server],
        ['HSTS', info.http.securityHeaders.strictTransportSecurity?.raw ?? 'missing'],
      ])
    );
  }
  if (info.dns !== null) {
    lines.push('### DNS', '');
    lines.push(
      ...renderRows([
        ['A', info.dns.a.join(', ') || null],
        ['AAAA', info.dns.aaaa.join(', ') || null],
        ['CNAME', info.dns.cname],
        ['NS', info.dns.ns.join(', ') || null],
        [
          'MX',
          info.dns.mx.map((record) => `${record.priority} ${record.exchange}`).join(', ') || null,
        ],
        [
          'CAA',
          info.dns.caa.records.map((record) => `${record.tag} ${record.value}`).join(', ') ||
            'none',
        ],
        ['DNSSEC', info.dns.dnssec.status],
      ])
    );
  }
  if (info.email !== null) {
    lines.push('### Email', '');
    lines.push(
      ...renderRows([
        ['SPF', info.email.spf.record ?? 'missing'],
        ['DMARC', info.email.dmarc.record ?? 'missing'],
        [
          'DKIM selectors',
          info.email.dkim.map((selector) => selector.selector).join(', ') || 'none found',
        ],
        ['MTA-STS', info.email.mtaSts.record ?? 'missing'],
      ])
    );
  }
  if (info.registration !== null) {
    lines.push('### Registration', '');
    lines.push(
      ...renderRows([
        ['Registrar', info.registration.registrar],
        ['Created', formatDate(info.registration.createdAt)],
        [
          'Expires',
          info.registration.expiresAt === null
            ? null
            : `${formatDate(info.registration.expiresAt)} (${info.registration.daysUntilExpiry ?? '?'} days)`,
        ],
        ['Source', `${info.registration.source} (${info.registration.server})`],
      ])
    );
  }
  if (info.agent !== null) {
    lines.push('### Agent readiness', '');
    lines.push(`**Level ${info.agent.level} of 5:** ${info.agent.levelName}`, '');
    lines.push('| Check | Status | Result |', '| --- | --- | --- |');
    for (const check of info.agent.checks) {
      lines.push(
        `| ${escapeCell(check.title)} | ${AGENT_STATUS_LABELS[check.status]} | ${escapeCell([check.message, ...check.notes].join(' '))} |`
      );
    }
    lines.push('');
    if (info.agent.nextLevel !== null) {
      lines.push(
        `Next level ${info.agent.nextLevel.level} (${info.agent.nextLevel.name}). ${info.agent.nextLevel.instruction}:`,
        ''
      );
      for (const requirement of info.agent.nextLevel.requirements) {
        lines.push(`- ${requirement}`);
      }
      lines.push('');
    }
  }
  if (info.findings.length > 0) {
    lines.push(
      '### Findings',
      '',
      '| Severity | Finding | Recommendation |',
      '| --- | --- | --- |'
    );
    for (const finding of info.findings) {
      lines.push(
        `| ${finding.severity} | ${escapeCell(`${finding.title}: ${finding.detail}`)} | ${escapeCell(finding.recommendation)} |`
      );
    }
    lines.push('');
  }
  if (info.errors.length > 0) {
    lines.push('### Errors', '');
    for (const error of info.errors) {
      lines.push(`- ${error.section}: ${error.message}`);
    }
    lines.push('');
  }
  return lines;
}

export function renderMarkdown(results: readonly BatchResult[]): string {
  const lines = ['# Domain report', ''];
  for (const result of results) {
    if (result.ok) {
      lines.push(...renderDomain(result.info));
    } else {
      lines.push(`## ${result.domain}`, '', `Lookup failed: ${result.error.message}`, '');
    }
  }
  return `${lines.join('\n').trimEnd()}\n`;
}
