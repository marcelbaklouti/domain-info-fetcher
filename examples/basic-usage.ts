import { fetchDomainInfo } from '../src/index.js';

const domain = process.argv[2] ?? 'example.com';
const info = await fetchDomainInfo(domain);

console.log(`Domain: ${info.domain.unicode}`);
console.log(`Score: ${String(info.score.value)} (${info.score.grade})`);

if (info.tls) {
  console.log(`Certificate issuer: ${info.tls.certificate.issuerName ?? 'unknown'}`);
  console.log(`Certificate days remaining: ${String(info.tls.certificate.daysRemaining)}`);
}

if (info.registration) {
  console.log(`Registrar: ${info.registration.registrar ?? 'unknown'}`);
  console.log(`Registration expires: ${info.registration.expiresAt ?? 'unknown'}`);
}

for (const finding of info.findings) {
  console.log(`[${finding.severity}] ${finding.title}`);
  console.log(`  ${finding.recommendation}`);
}

for (const sectionError of info.errors) {
  console.error(`${sectionError.section} could not be checked: ${sectionError.message}`);
}
