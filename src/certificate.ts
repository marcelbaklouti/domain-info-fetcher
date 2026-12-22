import { X509Certificate } from 'node:crypto';
import {
  describeNamedCurve,
  describePublicKeyAlgorithm,
  describeSignatureAlgorithm,
} from './algorithms.js';
import { readCertificateAlgorithms } from './der.js';
import type { CertificateInfo, PublicKeyInfo, SignatureInfo } from './types.js';

const MILLISECONDS_PER_DAY = 86400000;

export function daysBetween(from: Date, to: Date): number {
  return Math.floor((to.getTime() - from.getTime()) / MILLISECONDS_PER_DAY);
}

function parseDistinguishedName(distinguishedName: string): Record<string, string> {
  const attributes: Record<string, string> = {};
  for (const line of distinguishedName.split('\n')) {
    const separatorIndex = line.indexOf('=');
    if (separatorIndex <= 0) {
      continue;
    }
    const key = line.slice(0, separatorIndex).trim();
    const value = line.slice(separatorIndex + 1).trim();
    const existing = attributes[key];
    attributes[key] = existing === undefined ? value : `${existing}, ${value}`;
  }
  return attributes;
}

function parseSubjectAltNames(subjectAltName: string | undefined): string[] {
  if (subjectAltName === undefined || subjectAltName === '') {
    return [];
  }
  return subjectAltName
    .split(/,\s*/)
    .map((entry) => entry.trim())
    .filter((entry) => entry.startsWith('DNS:') || entry.startsWith('IP Address:'))
    .map((entry) => entry.slice(entry.indexOf(':') + 1).trim());
}

function readKeyDetails(certificate: X509Certificate): { size: number | null } {
  try {
    const { asymmetricKeyDetails } = certificate.publicKey;
    return { size: asymmetricKeyDetails?.modulusLength ?? null };
  } catch {
    return { size: null };
  }
}

function describeAlgorithms(certificate: X509Certificate): {
  publicKey: PublicKeyInfo;
  signature: SignatureInfo;
} {
  try {
    const identifiers = readCertificateAlgorithms(certificate.raw);
    const publicKeyAlgorithm = describePublicKeyAlgorithm(identifiers.publicKeyOid);
    const signatureAlgorithm = describeSignatureAlgorithm(identifiers.signatureOid);
    const curve =
      identifiers.publicKeyParameterOid === null
        ? null
        : describeNamedCurve(identifiers.publicKeyParameterOid);
    return {
      publicKey: {
        algorithm: publicKeyAlgorithm.name,
        oid: identifiers.publicKeyOid,
        size:
          curve?.size ?? publicKeyAlgorithm.fixedSize ?? readKeyDetails(certificate).size ?? null,
        curve: curve?.name ?? null,
        quantumSafe: publicKeyAlgorithm.quantumSafe,
      },
      signature: {
        algorithm: signatureAlgorithm.name,
        oid: identifiers.signatureOid,
        hash: signatureAlgorithm.hash,
        quantumSafe: signatureAlgorithm.quantumSafe,
      },
    };
  } catch {
    return {
      publicKey: { algorithm: 'Unknown', oid: null, size: null, curve: null, quantumSafe: false },
      signature: { algorithm: 'Unknown', oid: null, hash: null, quantumSafe: false },
    };
  }
}

function toPem(certificate: X509Certificate): string {
  const base64Lines = certificate.raw.toString('base64').match(/.{1,64}/g) ?? [];
  return `-----BEGIN CERTIFICATE-----\n${base64Lines.join('\n')}\n-----END CERTIFICATE-----\n`;
}

export function describeCertificate(
  certificateSource: X509Certificate | Buffer | string,
  now: Date,
  includePem: boolean
): CertificateInfo {
  const certificate =
    certificateSource instanceof X509Certificate
      ? certificateSource
      : new X509Certificate(certificateSource);
  const subject = parseDistinguishedName(certificate.subject);
  const issuer = parseDistinguishedName(certificate.issuer);
  const validFrom = certificate.validFromDate;
  const validTo = certificate.validToDate;
  const algorithms = describeAlgorithms(certificate);
  const certificateInfo: CertificateInfo = {
    subject,
    issuer,
    commonName: subject.CN ?? null,
    issuerName: issuer.O ?? issuer.CN ?? null,
    subjectAltNames: parseSubjectAltNames(certificate.subjectAltName),
    serialNumber: certificate.serialNumber,
    validFrom: validFrom.toISOString(),
    validTo: validTo.toISOString(),
    daysRemaining: daysBetween(now, validTo),
    expired: validTo.getTime() <= now.getTime(),
    notYetValid: validFrom.getTime() > now.getTime(),
    fingerprintSha256: certificate.fingerprint256,
    isCertificateAuthority: certificate.ca,
    selfSigned: certificate.subject === certificate.issuer,
    publicKey: algorithms.publicKey,
    signature: algorithms.signature,
  };
  if (includePem) {
    certificateInfo.pem = toPem(certificate);
  }
  return certificateInfo;
}
