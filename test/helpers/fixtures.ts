import { readFileSync } from 'node:fs';

function readFixture(name: string): string {
  return readFileSync(new URL(`../fixtures/${name}`, import.meta.url), 'utf8');
}

export const fixtures = {
  rootCertificate: readFixture('root.crt'),
  intermediateCertificate: readFixture('intermediate.crt'),
  leafCertificate: readFixture('leaf.crt'),
  leafChain: readFixture('leaf-chain.crt'),
  leafKey: readFixture('leaf.key'),
  rsaCertificate: readFixture('rsa.crt'),
  rsaKey: readFixture('rsa.key'),
  weakCertificate: readFixture('weak.crt'),
  weakKey: readFixture('weak.key'),
};
