import { fetchMultipleDomainInfo, formatReport } from '../src/index.js';

const domains = process.argv.slice(2);
const domainsToCheck = domains.length > 0 ? domains : ['example.com', 'example.org', 'example.net'];

const report = await fetchMultipleDomainInfo(domainsToCheck, {
  concurrency: 3,
  sections: ['tls', 'http', 'dns', 'email'],
  onProgress: ({ completed, total, domain }) => {
    console.error(`${String(completed)}/${String(total)} ${domain}`);
  },
});

console.log(formatReport(report, 'table'));
console.log(
  `${String(report.summary.succeeded)} succeeded, ${String(report.summary.failed)} failed, average score ${String(report.summary.averageScore ?? 'n/a')}`
);
