import { describe, expect, it } from 'vitest';
import {
  assessPostQuantum,
  auditDomain,
  calculateScore,
  checkPostQuantum,
  gradeForScore,
  type CertificateInfo,
  type TlsInfo,
} from '../src/index.js';
import { describeKeyExchange } from '../src/tls.js';
import { startScenario } from './helpers/scenario.js';

function createCertificate(quantumSafe: boolean, selfSigned = false): CertificateInfo {
  return {
    subject: { CN: 'example.test' },
    issuer: { CN: 'Issuer' },
    commonName: 'example.test',
    issuerName: 'Issuer',
    subjectAltNames: ['example.test'],
    serialNumber: '01',
    validFrom: '2026-01-01T00:00:00.000Z',
    validTo: '2028-01-01T00:00:00.000Z',
    daysRemaining: 365,
    expired: false,
    notYetValid: false,
    fingerprintSha256: 'AA',
    isCertificateAuthority: selfSigned,
    selfSigned,
    publicKey: quantumSafe
      ? {
          algorithm: 'ML-DSA-65',
          oid: '2.16.840.1.101.3.4.3.18',
          size: null,
          curve: null,
          quantumSafe: true,
        }
      : {
          algorithm: 'ECDSA',
          oid: '1.2.840.10045.2.1',
          size: 256,
          curve: 'P-256',
          quantumSafe: false,
        },
    signature: quantumSafe
      ? { algorithm: 'ML-DSA-65', oid: '2.16.840.1.101.3.4.3.18', hash: null, quantumSafe: true }
      : {
          algorithm: 'ECDSA with SHA-256',
          oid: '1.2.840.10045.4.3.2',
          hash: 'SHA-256',
          quantumSafe: false,
        },
  };
}

function createTls(overrides: Partial<TlsInfo> = {}): TlsInfo {
  const certificate = createCertificate(false);
  return {
    host: 'example.test',
    port: 443,
    remoteAddress: '192.0.2.1',
    protocol: 'TLSv1.3',
    cipher: {
      name: 'TLS_AES_256_GCM_SHA384',
      standardName: 'TLS_AES_256_GCM_SHA384',
      symmetricKeyBits: 256,
    },
    keyExchange: { type: 'ECDH', name: 'X25519', size: 253 },
    alpnProtocol: 'h2',
    trusted: true,
    trustError: null,
    hostnameMatches: true,
    certificate,
    chain: [certificate],
    supportedProtocols: { TLSv1: false, 'TLSv1.1': false, 'TLSv1.2': true, 'TLSv1.3': true },
    postQuantumProbe: { tested: true, supportedGroups: [], reason: null },
    handshakeTimeMs: 10,
    ...overrides,
  };
}

describe('assessPostQuantum', () => {
  it('is vulnerable with classical key exchange', () => {
    const assessment = assessPostQuantum(createTls(), null);
    expect(assessment.status).toBe('vulnerable');
    expect(assessment.summary).toContain('Not post-quantum secure');
    expect(assessment.notices.map((notice) => notice.id)).toEqual([
      'pq.key-exchange-classical',
      'pq.certificate-classical',
    ]);
    expect(assessment.notices[0]?.detail).toContain('X25519');
  });

  it('is partial with hybrid key exchange and classical certificates', () => {
    const assessment = assessPostQuantum(
      createTls({
        postQuantumProbe: { tested: true, supportedGroups: ['X25519MLKEM768'], reason: null },
        keyExchange: { type: 'ML-KEM hybrid', name: 'X25519MLKEM768', size: null },
      }),
      null
    );
    expect(assessment.status).toBe('partial');
    expect(assessment.keyExchange.classicalGroup).toBeNull();
    expect(assessment.authentication.algorithms).toEqual(['ECDSA P-256']);
  });

  it('is safe when key exchange and the whole chain are post-quantum', () => {
    const leaf = createCertificate(true);
    const classicalRoot = createCertificate(false, true);
    const assessment = assessPostQuantum(
      createTls({
        certificate: leaf,
        chain: [leaf, { ...classicalRoot, publicKey: leaf.publicKey }],
        postQuantumProbe: { tested: true, supportedGroups: ['X25519MLKEM768'], reason: null },
      }),
      null
    );
    expect(assessment.status).toBe('safe');
    expect(assessment.notices).toEqual([]);
  });

  it('is unknown when the probe could not run', () => {
    const assessment = assessPostQuantum(
      createTls({
        postQuantumProbe: { tested: false, supportedGroups: [], reason: 'No ML-KEM support.' },
      }),
      null
    );
    expect(assessment.status).toBe('unknown');
    expect(assessment.keyExchange.reason).toBe('No ML-KEM support.');
    expect(assessment.notices[0]).toMatchObject({
      id: 'pq.key-exchange-untested',
      severity: 'info',
    });
  });

  it('notes 128-bit ciphers, TLS 1.2 and unknown certificate algorithms', () => {
    const unknownCertificate = {
      ...createCertificate(false),
      publicKey: { algorithm: 'Unknown', oid: null, size: null, curve: null, quantumSafe: false },
    };
    const assessment = assessPostQuantum(
      createTls({
        protocol: 'TLSv1.2',
        supportedProtocols: null,
        cipher: {
          name: 'ECDHE-RSA-AES128-GCM-SHA256',
          standardName: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
          symmetricKeyBits: 128,
        },
        certificate: unknownCertificate,
        chain: [unknownCertificate],
      }),
      null
    );
    expect(assessment.symmetric.status).toBe('reduced-margin');
    expect(assessment.authentication.status).toBe('unknown');
    expect(assessment.notices.map((notice) => notice.id)).toEqual([
      'pq.tls13-required',
      'pq.key-exchange-classical',
      'pq.symmetric-reduced-margin',
    ]);
  });
});

describe('scoring', () => {
  it('maps scores to grades', () => {
    expect([100, 90, 89, 80, 79, 65, 64, 50, 49, 0].map(gradeForScore)).toEqual([
      'A',
      'A',
      'B',
      'B',
      'C',
      'C',
      'D',
      'D',
      'F',
      'F',
    ]);
  });

  it('subtracts penalties per severity and never goes below zero', () => {
    const finding = {
      id: 'x',
      category: 'tls',
      title: '',
      detail: '',
      recommendation: '',
    } as const;
    expect(calculateScore([])).toEqual({ value: 100, grade: 'A' });
    expect(
      calculateScore([
        { ...finding, severity: 'info' },
        { ...finding, severity: 'low' },
        { ...finding, severity: 'medium' },
      ])
    ).toEqual({ value: 87, grade: 'B' });
    expect(calculateScore(new Array(5).fill({ ...finding, severity: 'critical' })).value).toBe(0);
  });

  it('sorts findings by severity', () => {
    const tls = createTls({
      supportedProtocols: { TLSv1: true, 'TLSv1.1': false, 'TLSv1.2': true, 'TLSv1.3': false },
      certificate: { ...createCertificate(false), expired: true, daysRemaining: -3 },
    });
    const findings = auditDomain({
      tls,
      http: null,
      dns: null,
      email: null,
      registration: null,
      postQuantum: null,
    });
    expect(findings.map((finding) => finding.severity)).toEqual(['critical', 'medium', 'low']);
  });

  it('distinguishes certificate expiry windows', () => {
    const audit = (daysRemaining: number): string[] =>
      auditDomain({
        tls: createTls({ certificate: { ...createCertificate(false), daysRemaining } }),
        http: null,
        dns: null,
        email: null,
        registration: null,
        postQuantum: null,
      }).map((finding) => `${finding.severity}:${finding.id}`);
    expect(audit(10)).toEqual(['high:certificate.expiring-soon']);
    expect(audit(25)).toEqual(['medium:certificate.expiring-soon']);
    expect(audit(31)).toEqual([]);
  });
});

describe('describeKeyExchange', () => {
  it('labels ML-KEM groups the same on every Node.js version', () => {
    expect(describeKeyExchange('TLSGroup', 'X25519MLKEM768', null).type).toBe('ML-KEM hybrid');
    expect(describeKeyExchange('TLSGroup', 'MLKEM1024', null).type).toBe('ML-KEM');
    expect(describeKeyExchange('ECDH', 'X25519', 253)).toEqual({
      type: 'ECDH',
      name: 'X25519',
      size: 253,
    });
  });

  it('does not report a negotiated ML-KEM group as classical', async () => {
    const server = await startScenario();
    try {
      const assessment = await checkPostQuantum('example.test', server.options);
      expect(assessment.keyExchange.status).toBe('post-quantum');
      expect(assessment.keyExchange.classicalGroup).toBeNull();
    } finally {
      await server.close();
    }
  });
});
