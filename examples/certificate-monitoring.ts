import { checkCertificate } from '../src/index.js';

const minimumDaysRemaining = 21;
const domains = process.argv.slice(2);
const domainsToCheck = domains.length > 0 ? domains : ['example.com', 'example.org'];

let problemCount = 0;

for (const domain of domainsToCheck) {
  try {
    const { certificate, trusted, trustError } = await checkCertificate(domain);
    if (!trusted) {
      problemCount += 1;
      console.log(`${domain}: certificate is not trusted (${trustError ?? 'unknown reason'})`);
    } else if (certificate.daysRemaining < minimumDaysRemaining) {
      problemCount += 1;
      console.log(`${domain}: certificate expires in ${String(certificate.daysRemaining)} days`);
    } else {
      console.log(`${domain}: ok, ${String(certificate.daysRemaining)} days remaining`);
    }
  } catch (error) {
    problemCount += 1;
    console.log(`${domain}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

process.exitCode = problemCount > 0 ? 2 : 0;
