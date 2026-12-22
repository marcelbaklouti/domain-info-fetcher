import { describe, expect, it } from 'vitest';
import {
  describeNamedCurve,
  describePublicKeyAlgorithm,
  describeSignatureAlgorithm,
  symmetricKeyBitsFromCipher,
} from '../src/algorithms.js';
import { daysBetween } from '../src/certificate.js';
import { decodeObjectIdentifier, readCertificateAlgorithms, readDerElement } from '../src/der.js';
import { describeCertificate, DomainInfoError } from '../src/index.js';
import { fixtures } from './helpers/fixtures.js';

function encodeLength(length: number): number[] {
  if (length < 128) {
    return [length];
  }
  const bytes: number[] = [];
  let remaining = length;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining >>= 8;
  }
  return [0x80 | bytes.length, ...bytes];
}

function der(tag: number, ...children: (number[] | Buffer)[]): number[] {
  const content = children.flatMap((child) => [...child]);
  return [tag, ...encodeLength(content.length), ...content];
}

function objectIdentifier(dotted: string): number[] {
  const [first = 0, second = 0, ...rest] = dotted.split('.').map(Number);
  const bytes = [first * 40 + second];
  for (const component of rest) {
    const encoded = [component & 0x7f];
    let remaining = component >> 7;
    while (remaining > 0) {
      encoded.unshift((remaining & 0x7f) | 0x80);
      remaining >>= 7;
    }
    bytes.push(...encoded);
  }
  return der(0x06, bytes);
}

function buildSyntheticCertificate(algorithmOid: string): Buffer {
  const algorithm = der(0x30, objectIdentifier(algorithmOid));
  const name = der(0x30);
  const toBeSigned = der(
    0x30,
    der(0xa0, der(0x02, [2])),
    der(0x02, [1]),
    algorithm,
    name,
    der(0x30),
    name,
    der(0x30, algorithm, der(0x03, [0, ...new Array<number>(300).fill(7)]))
  );
  return Buffer.from(der(0x30, toBeSigned, algorithm, der(0x03, [0, 1, 2, 3])));
}

describe('describeCertificate', () => {
  const now = new Date('2027-01-01T00:00:00Z');

  it('describes an ECDSA leaf certificate', () => {
    const certificate = describeCertificate(fixtures.leafCertificate, now, false);
    expect(certificate.commonName).toBe('example.test');
    expect(certificate.issuerName).toBe('Fixture Trust');
    expect(certificate.subjectAltNames).toEqual([
      'example.test',
      'www.example.test',
      'mail.shop.example.test',
    ]);
    expect(certificate.publicKey).toEqual({
      algorithm: 'ECDSA',
      oid: '1.2.840.10045.2.1',
      size: 256,
      curve: 'P-256',
      quantumSafe: false,
    });
    expect(certificate.signature).toMatchObject({
      algorithm: 'ECDSA with SHA-384',
      hash: 'SHA-384',
    });
    expect(certificate.selfSigned).toBe(false);
    expect(certificate.isCertificateAuthority).toBe(false);
    expect(certificate.expired).toBe(false);
    expect(certificate.daysRemaining).toBeGreaterThan(36000);
    expect(certificate.fingerprintSha256).toMatch(/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
    expect(certificate.pem).toBeUndefined();
  });

  it('includes a PEM that round-trips when requested', () => {
    const certificate = describeCertificate(fixtures.leafCertificate, now, true);
    expect(certificate.pem).toContain('-----BEGIN CERTIFICATE-----');
    expect(describeCertificate(certificate.pem ?? '', now, false).fingerprintSha256).toBe(
      certificate.fingerprintSha256
    );
  });

  it('reads RSA key sizes and weak signatures', () => {
    expect(describeCertificate(fixtures.rsaCertificate, now, false).publicKey).toMatchObject({
      algorithm: 'RSA',
      size: 2048,
    });
    const weak = describeCertificate(fixtures.weakCertificate, now, false);
    expect(weak.publicKey.size).toBe(1024);
    expect(weak.signature.hash).toBe('SHA-1');
    expect(weak.selfSigned).toBe(true);
  });

  it('marks certificate authorities and expiry relative to the given time', () => {
    expect(describeCertificate(fixtures.rootCertificate, now, false).isCertificateAuthority).toBe(
      true
    );
    const future = describeCertificate(
      fixtures.leafCertificate,
      new Date('2200-01-01T00:00:00Z'),
      false
    );
    expect(future.expired).toBe(true);
    expect(future.daysRemaining).toBeLessThan(0);
    const past = describeCertificate(
      fixtures.leafCertificate,
      new Date('2000-01-01T00:00:00Z'),
      false
    );
    expect(past.notYetValid).toBe(true);
  });
});

describe('DER and algorithm tables', () => {
  it('extracts post-quantum algorithm identifiers', () => {
    const identifiers = readCertificateAlgorithms(
      buildSyntheticCertificate('2.16.840.1.101.3.4.3.18')
    );
    expect(identifiers.signatureOid).toBe('2.16.840.1.101.3.4.3.18');
    expect(identifiers.publicKeyOid).toBe('2.16.840.1.101.3.4.3.18');
    expect(describePublicKeyAlgorithm(identifiers.publicKeyOid)).toEqual({
      name: 'ML-DSA-65',
      quantumSafe: true,
    });
    expect(describeSignatureAlgorithm(identifiers.signatureOid).quantumSafe).toBe(true);
  });

  it('names SLH-DSA parameter sets and unknown algorithms', () => {
    expect(describeSignatureAlgorithm('2.16.840.1.101.3.4.3.20').name).toBe('SLH-DSA-SHA2-128s');
    expect(describePublicKeyAlgorithm('2.16.840.1.101.3.4.3.31')).toEqual({
      name: 'SLH-DSA-SHAKE-256f',
      quantumSafe: true,
    });
    expect(describePublicKeyAlgorithm('1.2.3.4')).toEqual({
      name: 'Unknown (1.2.3.4)',
      quantumSafe: false,
    });
    expect(describeNamedCurve('1.3.132.0.34')).toEqual({ name: 'P-384', size: 384 });
    expect(describeNamedCurve('1.2.3')).toBeNull();
  });

  it('decodes object identifiers with multi-byte arcs', () => {
    const encoded = Uint8Array.from(objectIdentifier('1.2.840.113549.1.1.11'));
    expect(decodeObjectIdentifier(encoded, readDerElement(encoded, 0))).toBe(
      '1.2.840.113549.1.1.11'
    );
  });

  it('rejects truncated structures', () => {
    expect(() => readDerElement(Uint8Array.from([0x30]), 0)).toThrow(DomainInfoError);
    expect(() => readDerElement(Uint8Array.from([0x30, 0x05, 0x01]), 0)).toThrow(DomainInfoError);
    expect(() => readCertificateAlgorithms(Uint8Array.from([0x30, 0x00]))).toThrow(DomainInfoError);
  });

  it('derives symmetric key sizes from cipher names', () => {
    expect(symmetricKeyBitsFromCipher('TLS_AES_256_GCM_SHA384')).toBe(256);
    expect(symmetricKeyBitsFromCipher('TLS_AES_128_GCM_SHA256')).toBe(128);
    expect(symmetricKeyBitsFromCipher('TLS_CHACHA20_POLY1305_SHA256')).toBe(256);
    expect(symmetricKeyBitsFromCipher('ECDHE-RSA-AES128-GCM-SHA256')).toBe(128);
    expect(symmetricKeyBitsFromCipher('TLS_RSA_WITH_3DES_EDE_CBC_SHA')).toBe(112);
    expect(symmetricKeyBitsFromCipher('SOMETHING_ELSE')).toBeNull();
  });

  it('counts whole days', () => {
    expect(daysBetween(new Date('2027-01-01T00:00:00Z'), new Date('2027-01-31T12:00:00Z'))).toBe(
      30
    );
    expect(daysBetween(new Date('2027-01-02T00:00:00Z'), new Date('2027-01-01T00:00:00Z'))).toBe(
      -1
    );
  });
});
