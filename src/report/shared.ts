import { styleText } from 'node:util';
import type {
  BatchReport,
  BatchResult,
  DomainInfo,
  PostQuantumStatus,
  Severity,
} from '../types.js';

export type ReportInput = DomainInfo | BatchReport | readonly BatchResult[];

export type TextStyle = Parameters<typeof styleText>[0];

export type Painter = (style: TextStyle, text: string) => string;

export function createPainter(enabled: boolean): Painter {
  if (!enabled) {
    return (_style, text) => text;
  }
  return (style, text) => styleText(style, text, { validateStream: false });
}

function isBatchReport(input: ReportInput): input is BatchReport {
  return 'results' in input && 'summary' in input;
}

function isDomainInfo(input: ReportInput): input is DomainInfo {
  return 'domain' in input && 'findings' in input;
}

export function isSingleDomain(input: ReportInput): input is DomainInfo {
  return isDomainInfo(input);
}

export function toBatchResults(input: ReportInput): readonly BatchResult[] {
  if (isDomainInfo(input)) {
    return [{ domain: input.domain.ascii, ok: true, info: input }];
  }
  return isBatchReport(input) ? input.results : input;
}

export function succeededInfos(results: readonly BatchResult[]): DomainInfo[] {
  return results.flatMap((result) => (result.ok ? [result.info] : []));
}

export function formatDate(isoDate: string | null): string {
  return isoDate === null ? 'unknown' : isoDate.slice(0, 10);
}

export const POST_QUANTUM_LABELS: Record<PostQuantumStatus, string> = {
  safe: 'post-quantum secure',
  partial: 'post-quantum key exchange, classical certificates',
  vulnerable: 'NOT post-quantum secure',
  unknown: 'not determined',
};

export const SEVERITY_STYLES: Record<Severity, TextStyle> = {
  critical: ['bold', 'red'],
  high: 'red',
  medium: 'yellow',
  low: 'cyan',
  info: 'gray',
};

export function countFindings(info: DomainInfo): Record<Severity, number> {
  const counts: Record<Severity, number> = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
  for (const finding of info.findings) {
    counts[finding.severity] += 1;
  }
  return counts;
}

export function transformStrings<Value>(value: Value, transform: (text: string) => string): Value {
  if (typeof value === 'string') {
    return transform(value) as Value;
  }
  if (Array.isArray(value)) {
    return value.map((item: unknown) => transformStrings(item, transform)) as Value;
  }
  if (typeof value === 'object' && value !== null) {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [key, transformStrings(item, transform)])
    ) as Value;
  }
  return value;
}

export function stripControlCharacters(text: string): string {
  return text.replace(/\p{Cc}+/gu, ' ');
}

export function escapeMarkdown(text: string): string {
  return stripControlCharacters(text).replace(/[\\|<>[\]`]/g, (character) => `\\${character}`);
}
