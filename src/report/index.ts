import { DomainInfoError } from '../errors.js';
import { renderCsv } from './csv.js';
import { renderMarkdown } from './markdown.js';
import { renderSarif } from './sarif.js';
import {
  createPainter,
  isSingleDomain,
  succeededInfos,
  toBatchResults,
  type ReportInput,
} from './shared.js';
import { renderDomainText, renderSummaryText } from './text.js';

export const REPORT_FORMATS = ['table', 'json', 'ndjson', 'csv', 'markdown', 'sarif'] as const;

export type ReportFormat = (typeof REPORT_FORMATS)[number];

export interface ReportOptions {
  color?: boolean;
  details?: boolean;
}

export function formatReport(
  input: ReportInput,
  format: ReportFormat = 'table',
  options: ReportOptions = {}
): string {
  const results = toBatchResults(input);
  switch (format) {
    case 'json':
      return `${JSON.stringify(isSingleDomain(input) ? input : Array.isArray(input) ? { results } : input, null, 2)}\n`;
    case 'ndjson':
      return results.map((result) => `${JSON.stringify(result)}\n`).join('');
    case 'csv':
      return renderCsv(results);
    case 'markdown':
      return renderMarkdown(results);
    case 'sarif':
      return renderSarif(results);
    case 'table': {
      const paint = createPainter(options.color ?? false);
      if (isSingleDomain(input)) {
        return renderDomainText(input, paint);
      }
      const detailText =
        options.details === true
          ? succeededInfos(results)
              .map((info) => `${renderDomainText(info, paint)}\n`)
              .join('')
          : '';
      return `${detailText}${renderSummaryText(results, paint)}`;
    }
    default:
      throw new DomainInfoError('INVALID_OPTION', `Unknown report format: ${String(format)}`);
  }
}
