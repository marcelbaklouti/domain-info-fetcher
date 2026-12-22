import { stripVTControlCharacters } from 'node:util';
import { AGENT_CATEGORY_TITLES } from '../agent/definitions.js';
import {
  AGENT_CHECK_CATEGORIES,
  TLS_PROTOCOL_VERSIONS,
  type AgentCheck,
  type AgentReadinessLevel,
  type BatchResult,
  type DomainInfo,
  type Grade,
} from '../types.js';
import {
  countFindings,
  formatDate,
  POST_QUANTUM_LABELS,
  SEVERITY_STYLES,
  type Painter,
  type TextStyle,
} from './shared.js';

const LABEL_WIDTH = 18;
const WRAP_WIDTH = 96;

const GRADE_STYLES: Record<Grade, TextStyle> = {
  A: ['bold', 'green'],
  B: 'green',
  C: 'yellow',
  D: 'yellow',
  F: ['bold', 'red'],
};

function wrapText(text: string, width: number): string[] {
  const lines: string[] = [];
  let currentLine = '';
  for (const word of text.split(/\s+/)) {
    if (currentLine !== '' && currentLine.length + 1 + word.length > width) {
      lines.push(currentLine);
      currentLine = word;
    } else {
      currentLine = currentLine === '' ? word : `${currentLine} ${word}`;
    }
  }
  if (currentLine !== '') {
    lines.push(currentLine);
  }
  return lines;
}

function row(label: string, value: string | null): string[] {
  if (value === null || value === '') {
    return [];
  }
  return [`  ${label.padEnd(LABEL_WIDTH)}${value}`];
}

function listRows(label: string, values: readonly string[]): string[] {
  return values
    .flatMap((value, index) => row(index === 0 ? label : '', value))
    .map((line, index) => (index === 0 ? line : `  ${' '.repeat(LABEL_WIDTH)}${line.trimStart()}`));
}

function yesNo(paint: Painter, value: boolean, yesText = 'yes', noText = 'no'): string {
  return value ? paint('green', yesText) : paint('red', noText);
}

function renderTls(info: DomainInfo, paint: Painter): string[] {
  const { tls } = info;
  if (tls === null) {
    return [];
  }
  const { certificate } = tls;
  const daysStyle: TextStyle =
    certificate.daysRemaining <= 14 ? 'red' : certificate.daysRemaining <= 30 ? 'yellow' : 'green';
  const keyDescription = [
    certificate.publicKey.algorithm,
    certificate.publicKey.curve,
    certificate.publicKey.curve !== null || certificate.publicKey.size === null
      ? null
      : `${certificate.publicKey.size} bit`,
  ]
    .filter((part) => part !== null)
    .join(' ');
  const lines = [paint('bold', 'TLS and certificate')];
  lines.push(...row('Protocol', `${tls.protocol ?? 'unknown'}, ${tls.cipher.standardName}`));
  if (tls.supportedProtocols !== null) {
    const supported = tls.supportedProtocols;
    const versionSummary = TLS_PROTOCOL_VERSIONS.map((version) => {
      const label = version.replace('TLSv', 'TLS ').replace(/^TLS 1$/, 'TLS 1.0');
      const outcome = supported[version];
      if (outcome === null) {
        return paint('gray', `${label} ?`);
      }
      const isLegacy = version === 'TLSv1' || version === 'TLSv1.1';
      const style: TextStyle = outcome === isLegacy ? 'red' : 'green';
      return paint(style, `${label} ${outcome ? 'on' : 'off'}`);
    }).join('  ');
    lines.push(...row('Versions', versionSummary));
  }
  lines.push(
    ...row('Issued to', certificate.commonName ?? certificate.subjectAltNames[0] ?? 'unknown')
  );
  lines.push(...row('Issued by', certificate.issuerName ?? 'unknown'));
  lines.push(
    ...row(
      'Valid until',
      `${formatDate(certificate.validTo)} (${paint(daysStyle, `${certificate.daysRemaining} days left`)})`
    )
  );
  lines.push(...row('Key', `${keyDescription}, signed with ${certificate.signature.algorithm}`));
  lines.push(
    ...row(
      'Trusted',
      tls.trusted ? paint('green', 'yes') : paint('red', `no (${tls.trustError ?? 'unknown'})`)
    )
  );
  lines.push(...row('Host name match', yesNo(paint, tls.hostnameMatches)));
  if (certificate.subjectAltNames.length > 0) {
    const shownNames = certificate.subjectAltNames.slice(0, 6);
    const hiddenCount = certificate.subjectAltNames.length - shownNames.length;
    lines.push(
      ...row('Names', `${shownNames.join(', ')}${hiddenCount > 0 ? ` (+${hiddenCount} more)` : ''}`)
    );
  }
  return [...lines, ''];
}

function renderPostQuantum(info: DomainInfo, paint: Painter): string[] {
  const { postQuantum } = info;
  if (postQuantum === null) {
    return [];
  }
  const statusStyles: Record<typeof postQuantum.status, TextStyle> = {
    safe: ['bold', 'green'],
    partial: 'green',
    vulnerable: ['bold', 'yellow'],
    unknown: 'gray',
  };
  const lines = [paint('bold', 'Post-quantum readiness')];
  lines.push(
    ...row(
      'Status',
      paint(statusStyles[postQuantum.status], POST_QUANTUM_LABELS[postQuantum.status])
    )
  );
  const keyExchangeText =
    postQuantum.keyExchange.status === 'post-quantum'
      ? paint('green', `hybrid (${postQuantum.keyExchange.supportedGroups.join(', ')})`)
      : postQuantum.keyExchange.status === 'classical'
        ? paint(
            'yellow',
            `classical only${postQuantum.keyExchange.classicalGroup === null ? '' : ` (${postQuantum.keyExchange.classicalGroup})`}`
          )
        : paint('gray', 'not tested');
  lines.push(...row('Key exchange', keyExchangeText));
  lines.push(
    ...row(
      'Certificates',
      postQuantum.authentication.status === 'post-quantum'
        ? paint('green', postQuantum.authentication.algorithms.join(', '))
        : `${postQuantum.authentication.status} (${postQuantum.authentication.algorithms.join(', ')})`
    )
  );
  for (const notice of postQuantum.notices) {
    lines.push('');
    lines.push(`  ${paint(SEVERITY_STYLES[notice.severity], `NOTICE: ${notice.title}`)}`);
    for (const detailLine of wrapText(notice.detail, WRAP_WIDTH - 4)) {
      lines.push(`    ${detailLine}`);
    }
    lines.push(`    ${paint('bold', 'How to migrate:')}`);
    notice.migration.forEach((step, index) => {
      wrapText(step, WRAP_WIDTH - 9).forEach((stepLine, lineIndex) => {
        lines.push(lineIndex === 0 ? `      ${index + 1}. ${stepLine}` : `         ${stepLine}`);
      });
    });
  }
  if (postQuantum.notices.length > 0) {
    lines.push('', `  ${paint('gray', `Migration guide: ${postQuantum.migrationGuideUrl}`)}`);
  }
  return [...lines, ''];
}

function renderHttp(info: DomainInfo, paint: Painter): string[] {
  const { http } = info;
  if (http === null) {
    return [];
  }
  const statusStyle: TextStyle =
    http.status >= 500 ? 'red' : http.status >= 400 ? 'yellow' : 'green';
  const headers = http.securityHeaders;
  const headerChecks: [string, boolean][] = [
    ['HSTS', headers.strictTransportSecurity !== null],
    ['CSP', headers.contentSecurityPolicy !== null],
    ['X-Content-Type-Options', headers.xContentTypeOptions !== null],
    [
      'X-Frame-Options',
      headers.xFrameOptions !== null ||
        /frame-ancestors/i.test(headers.contentSecurityPolicy ?? ''),
    ],
    ['Referrer-Policy', headers.referrerPolicy !== null],
    ['Permissions-Policy', headers.permissionsPolicy !== null],
  ];
  const lines = [paint('bold', 'HTTP')];
  lines.push(...row('Status', paint(statusStyle, `${http.status} ${http.statusText}`.trim())));
  if (http.redirects.length > 0) {
    lines.push(...row('Redirects to', http.finalUrl));
  }
  lines.push(...row('Server', http.server));
  lines.push(
    ...row(
      'HTTP to HTTPS',
      !http.plainHttp.reachable
        ? paint('gray', 'port 80 not reachable')
        : yesNo(paint, http.plainHttp.redirectsToHttps === true, 'redirects', 'no redirect')
    )
  );
  lines.push(...row('HTTP/3', http.http3Advertised ? 'advertised' : null));
  const presentHeaders = headerChecks.filter(([, present]) => present).map(([name]) => name);
  const missingHeaders = headerChecks.filter(([, present]) => !present).map(([name]) => name);
  lines.push(
    ...row(
      'Headers set',
      presentHeaders.length === 0 ? null : paint('green', presentHeaders.join(', '))
    )
  );
  lines.push(
    ...row(
      'Headers missing',
      missingHeaders.length === 0 ? null : paint('yellow', missingHeaders.join(', '))
    )
  );
  return [...lines, ''];
}

function renderDns(info: DomainInfo, paint: Painter): string[] {
  const { dns } = info;
  if (dns === null) {
    return [];
  }
  const dnssecStyle: TextStyle =
    dns.dnssec.status === 'signed' ? 'green' : dns.dnssec.status === 'unsigned' ? 'yellow' : 'gray';
  const lines = [paint('bold', 'DNS')];
  lines.push(...listRows('A', dns.a));
  lines.push(...listRows('AAAA', dns.aaaa));
  lines.push(...row('CNAME', dns.cname));
  lines.push(...listRows('Name servers', dns.ns));
  lines.push(
    ...listRows(
      'MX',
      dns.mx.map((record) => `${record.priority} ${record.exchange}`)
    )
  );
  lines.push(
    ...row(
      'CAA',
      dns.caa.records.length === 0
        ? paint('yellow', 'none')
        : dns.caa.records.map((record) => `${record.tag} ${record.value}`).join(', ')
    )
  );
  lines.push(...row('DNSSEC', paint(dnssecStyle, dns.dnssec.status)));
  if (dns.https.length > 0) {
    lines.push(
      ...row(
        'HTTPS record',
        dns.https.map((record) => record.alpn.join('/') || record.target).join(', ')
      )
    );
  }
  if (dns.txt.length > 0) {
    lines.push(...row('TXT records', String(dns.txt.length)));
  }
  return [...lines, ''];
}

function renderEmail(info: DomainInfo, paint: Painter): string[] {
  const { email } = info;
  if (email === null) {
    return [];
  }
  const missing = paint('yellow', 'missing');
  const lines = [paint('bold', `Email security (${email.domain})`)];
  lines.push(...row('SPF', email.spf.record ?? missing));
  lines.push(
    ...row(
      'DMARC',
      email.dmarc.record === null ? missing : `policy ${email.dmarc.policy ?? 'unknown'}`
    )
  );
  lines.push(
    ...row(
      'DKIM',
      email.dkim.length === 0
        ? paint('gray', 'no common selector found')
        : email.dkim
            .map(
              (selector) =>
                `${selector.selector} (${selector.keyType}${selector.keyBits === null ? '' : ` ${selector.keyBits} bit`})`
            )
            .join(', ')
    )
  );
  lines.push(...row('MTA-STS', email.mtaSts.record === null ? paint('gray', 'not set') : 'set'));
  return [...lines, ''];
}

function renderRegistration(info: DomainInfo, paint: Painter): string[] {
  const { registration } = info;
  if (registration === null) {
    return [];
  }
  const days = registration.daysUntilExpiry;
  const daysStyle: TextStyle =
    days === null ? 'gray' : days <= 30 ? 'red' : days <= 60 ? 'yellow' : 'green';
  const lines = [paint('bold', 'Registration')];
  lines.push(...row('Registrar', registration.registrar));
  lines.push(
    ...row('Created', registration.createdAt === null ? null : formatDate(registration.createdAt))
  );
  lines.push(
    ...row(
      'Expires',
      registration.expiresAt === null
        ? null
        : `${formatDate(registration.expiresAt)} (${paint(daysStyle, `${days ?? '?'} days left`)})`
    )
  );
  lines.push(...row('Status', registration.statuses.join(', ')));
  lines.push(...row('Source', `${registration.source.toUpperCase()} (${registration.server})`));
  return [...lines, ''];
}

const AGENT_LEVEL_STYLES: Record<AgentReadinessLevel, TextStyle> = {
  0: ['bold', 'red'],
  1: 'yellow',
  2: 'yellow',
  3: 'green',
  4: 'green',
  5: ['bold', 'green'],
};
const AGENT_STATUS_WIDTH = 9;
const AGENT_TITLE_WIDTH = 26;
const AGENT_CATEGORY_WIDTH = 30;

function describeAgentStatus(check: AgentCheck): { label: string; style: TextStyle } {
  switch (check.status) {
    case 'pass':
      return { label: 'ok', style: 'green' };
    case 'fail':
      return { label: 'missing', style: check.countsTowardLevel ? 'yellow' : 'gray' };
    case 'unable':
      return { label: 'unknown', style: 'gray' };
    case 'neutral':
      return { label: 'optional', style: 'gray' };
  }
}

function renderAgent(info: DomainInfo, paint: Painter, detailed: boolean): string[] {
  const { agent } = info;
  if (agent === null) {
    return [];
  }
  const lines = [paint('bold', 'Agent readiness')];
  lines.push(
    ...row(
      'Level',
      paint(AGENT_LEVEL_STYLES[agent.level], `${agent.level} of 5  ${agent.levelName}`)
    )
  );
  lines.push(
    ...row(
      'Checks',
      `${agent.summary.pass} ok, ${agent.summary.fail} missing, ${agent.summary.neutral} optional${agent.summary.unable > 0 ? `, ${agent.summary.unable} unknown` : ''}`
    )
  );
  if (agent.isCommerce) {
    lines.push(...row('Commerce site', agent.commerceSignals.join(', ')));
  }
  const blockedSearchBots = agent.aiBots
    .filter((bot) => bot.purpose === 'search' && bot.access === 'blocked')
    .map((bot) => bot.userAgent);
  if (blockedSearchBots.length > 0) {
    lines.push(...row('Blocked AI search', paint('yellow', blockedSearchBots.join(', '))));
  }
  for (const category of AGENT_CHECK_CATEGORIES) {
    const checks = agent.checks.filter((check) => check.category === category);
    const passedCount = checks.filter((check) => check.status === 'pass').length;
    const countText = `${passedCount} of ${checks.length} ok`;
    lines.push(
      '',
      `  ${paint('bold', AGENT_CATEGORY_TITLES[category].padEnd(AGENT_CATEGORY_WIDTH))}${paint(passedCount === checks.length ? 'green' : 'gray', countText)}`
    );
    if (!detailed) {
      const groups: [string, AgentCheck[]][] = [
        ['missing', checks.filter((check) => check.status === 'fail')],
        ['optional', checks.filter((check) => check.status === 'neutral')],
        ['unknown', checks.filter((check) => check.status === 'unable')],
      ];
      for (const [label, groupChecks] of groups) {
        if (groupChecks.length === 0) {
          continue;
        }
        const titles = groupChecks.map((check) => check.title).join(', ');
        const indentation = ' '.repeat(4 + AGENT_STATUS_WIDTH);
        wrapText(titles, WRAP_WIDTH - indentation.length).forEach((titleLine, index) => {
          const style = describeAgentStatus(groupChecks[0] as AgentCheck).style;
          lines.push(
            `${index === 0 ? `    ${paint(style, label.padEnd(AGENT_STATUS_WIDTH))}` : indentation}${titleLine}`
          );
        });
      }
      continue;
    }
    for (const check of checks) {
      const { label, style } = describeAgentStatus(check);
      const prefix = `    ${paint(style, label.padEnd(AGENT_STATUS_WIDTH))}${check.title.padEnd(AGENT_TITLE_WIDTH)}`;
      const indentation = ' '.repeat(4 + AGENT_STATUS_WIDTH + AGENT_TITLE_WIDTH);
      wrapText(check.message, WRAP_WIDTH - indentation.length).forEach((messageLine, index) => {
        lines.push(index === 0 ? `${prefix}${messageLine}` : `${indentation}${messageLine}`);
      });
      for (const note of check.notes) {
        for (const noteLine of wrapText(note, WRAP_WIDTH - indentation.length)) {
          lines.push(`${indentation}${paint('gray', noteLine)}`);
        }
      }
    }
  }
  if (agent.nextLevel !== null) {
    lines.push(
      '',
      `  ${paint('bold', `Next level ${agent.nextLevel.level} (${agent.nextLevel.name}). ${agent.nextLevel.instruction}:`)}`
    );
    agent.nextLevel.requirements.forEach((requirement) => {
      wrapText(requirement, WRAP_WIDTH - 6).forEach((requirementLine, lineIndex) => {
        lines.push(lineIndex === 0 ? `    - ${requirementLine}` : `      ${requirementLine}`);
      });
    });
  }
  return [...lines, ''];
}

function hasSecuritySections(info: DomainInfo): boolean {
  return (
    info.tls !== null ||
    info.http !== null ||
    info.dns !== null ||
    info.email !== null ||
    info.registration !== null
  );
}

function renderFindings(info: DomainInfo, paint: Painter): string[] {
  if (info.findings.length === 0) {
    return hasSecuritySections(info) ? [paint('green', 'No findings.'), ''] : [];
  }
  const lines = [paint('bold', `Findings (${info.findings.length})`)];
  for (const finding of info.findings) {
    const severityLabel = paint(
      SEVERITY_STYLES[finding.severity],
      finding.severity.toUpperCase().padEnd(9)
    );
    lines.push(`  ${severityLabel}${finding.title}`);
    if (finding.category !== 'post-quantum') {
      for (const recommendationLine of wrapText(finding.recommendation, WRAP_WIDTH - 11)) {
        lines.push(`  ${' '.repeat(9)}${paint('gray', recommendationLine)}`);
      }
    }
  }
  return [...lines, ''];
}

export function renderDomainText(info: DomainInfo, paint: Painter, detailed = false): string {
  const title =
    info.domain.unicode === info.domain.ascii
      ? info.domain.ascii
      : `${info.domain.unicode} (${info.domain.ascii})`;
  const showScore = hasSecuritySections(info) || info.findings.length > 0;
  const scoreText = showScore
    ? paint(GRADE_STYLES[info.score.grade], `Grade ${info.score.grade}  ${info.score.value}/100`)
    : '';
  const lines = [`${paint(['bold', 'underline'], title)}  ${scoreText}`.trimEnd(), ''];
  lines.push(...renderTls(info, paint));
  lines.push(...renderPostQuantum(info, paint));
  lines.push(...renderHttp(info, paint));
  lines.push(...renderDns(info, paint));
  lines.push(...renderEmail(info, paint));
  lines.push(...renderRegistration(info, paint));
  lines.push(...renderAgent(info, paint, detailed || !hasSecuritySections(info)));
  lines.push(...renderFindings(info, paint));
  if (info.errors.length > 0) {
    lines.push(paint('bold', 'Could not be checked'));
    for (const error of info.errors) {
      lines.push(`  ${paint('red', error.section.padEnd(LABEL_WIDTH))}${error.message}`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

function visibleLength(text: string): number {
  return stripVTControlCharacters(text).length;
}

function renderTable(headers: string[], rows: string[][], paint: Painter): string[] {
  const widths = headers.map((header, columnIndex) =>
    Math.max(header.length, ...rows.map((cells) => visibleLength(cells[columnIndex] ?? '')))
  );
  const pad = (text: string, width: number): string =>
    text + ' '.repeat(Math.max(0, width - visibleLength(text)));
  return [
    paint('bold', headers.map((header, index) => pad(header, widths[index] ?? 0)).join('  ')),
    ...rows.map((cells) =>
      cells
        .map((cell, index) => pad(cell, widths[index] ?? 0))
        .join('  ')
        .trimEnd()
    ),
  ];
}

export function renderSummaryText(results: readonly BatchResult[], paint: Painter): string {
  const succeeded = results.filter((result) => result.ok);
  const failed = results.filter((result) => !result.ok);
  const rows = succeeded.map(({ info }) => {
    const counts = countFindings(info);
    const certificateDays = info.tls?.certificate.daysRemaining;
    const domainDays = info.registration?.daysUntilExpiry;
    return [
      info.domain.ascii,
      paint(GRADE_STYLES[info.score.grade], `${info.score.grade} ${info.score.value}`),
      info.http === null ? '-' : String(info.http.status),
      certificateDays === undefined
        ? '-'
        : paint(certificateDays <= 30 ? 'yellow' : 'green', `${certificateDays} d`),
      domainDays === undefined || domainDays === null
        ? '-'
        : paint(domainDays <= 60 ? 'yellow' : 'green', `${domainDays} d`),
      info.postQuantum === null
        ? '-'
        : paint(
            info.postQuantum.status === 'vulnerable'
              ? 'yellow'
              : info.postQuantum.status === 'unknown'
                ? 'gray'
                : 'green',
            info.postQuantum.status
          ),
      info.agent === null
        ? '-'
        : paint(AGENT_LEVEL_STYLES[info.agent.level], `${info.agent.level}/5`),
      `${counts.critical}/${counts.high}/${counts.medium}/${counts.low}`,
    ];
  });
  const lines: string[] = [];
  if (rows.length > 0) {
    lines.push(
      ...renderTable(
        [
          'Domain',
          'Score',
          'HTTP',
          'Certificate',
          'Registration',
          'Post-quantum',
          'Agent',
          'Crit/High/Med/Low',
        ],
        rows,
        paint
      ),
      ''
    );
  }
  if (failed.length > 0) {
    lines.push(paint('bold', 'Failed lookups'));
    for (const result of failed) {
      if (!result.ok) {
        lines.push(`  ${paint('red', result.domain)}  ${result.error.message}`);
      }
    }
    lines.push('');
  }
  lines.push(
    `${paint('bold', 'Summary')}  ${paint('green', `${succeeded.length} succeeded`)}, ${paint(failed.length > 0 ? 'red' : 'gray', `${failed.length} failed`)}`
  );
  return `${lines.join('\n')}\n`;
}
