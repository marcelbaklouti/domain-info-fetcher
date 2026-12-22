interface PublicKeyAlgorithm {
  name: string;
  quantumSafe: boolean;
  fixedSize?: number;
}

interface SignatureAlgorithm {
  name: string;
  hash: string | null;
  quantumSafe: boolean;
}

const PUBLIC_KEY_ALGORITHMS: Record<string, PublicKeyAlgorithm> = {
  '1.2.840.113549.1.1.1': { name: 'RSA', quantumSafe: false },
  '1.2.840.113549.1.1.10': { name: 'RSA-PSS', quantumSafe: false },
  '1.2.840.10045.2.1': { name: 'ECDSA', quantumSafe: false },
  '1.2.840.10040.4.1': { name: 'DSA', quantumSafe: false },
  '1.3.101.112': { name: 'Ed25519', quantumSafe: false, fixedSize: 256 },
  '1.3.101.113': { name: 'Ed448', quantumSafe: false, fixedSize: 456 },
  '2.16.840.1.101.3.4.3.17': { name: 'ML-DSA-44', quantumSafe: true },
  '2.16.840.1.101.3.4.3.18': { name: 'ML-DSA-65', quantumSafe: true },
  '2.16.840.1.101.3.4.3.19': { name: 'ML-DSA-87', quantumSafe: true },
};

const SIGNATURE_ALGORITHMS: Record<string, SignatureAlgorithm> = {
  '1.2.840.113549.1.1.4': { name: 'RSA with MD5', hash: 'MD5', quantumSafe: false },
  '1.2.840.113549.1.1.5': { name: 'RSA with SHA-1', hash: 'SHA-1', quantumSafe: false },
  '1.2.840.113549.1.1.11': { name: 'RSA with SHA-256', hash: 'SHA-256', quantumSafe: false },
  '1.2.840.113549.1.1.12': { name: 'RSA with SHA-384', hash: 'SHA-384', quantumSafe: false },
  '1.2.840.113549.1.1.13': { name: 'RSA with SHA-512', hash: 'SHA-512', quantumSafe: false },
  '1.2.840.113549.1.1.10': { name: 'RSASSA-PSS', hash: null, quantumSafe: false },
  '1.2.840.10045.4.1': { name: 'ECDSA with SHA-1', hash: 'SHA-1', quantumSafe: false },
  '1.2.840.10045.4.3.2': { name: 'ECDSA with SHA-256', hash: 'SHA-256', quantumSafe: false },
  '1.2.840.10045.4.3.3': { name: 'ECDSA with SHA-384', hash: 'SHA-384', quantumSafe: false },
  '1.2.840.10045.4.3.4': { name: 'ECDSA with SHA-512', hash: 'SHA-512', quantumSafe: false },
  '1.3.101.112': { name: 'Ed25519', hash: null, quantumSafe: false },
  '1.3.101.113': { name: 'Ed448', hash: null, quantumSafe: false },
  '2.16.840.1.101.3.4.3.17': { name: 'ML-DSA-44', hash: null, quantumSafe: true },
  '2.16.840.1.101.3.4.3.18': { name: 'ML-DSA-65', hash: null, quantumSafe: true },
  '2.16.840.1.101.3.4.3.19': { name: 'ML-DSA-87', hash: null, quantumSafe: true },
};

const SLH_DSA_PARAMETER_SETS = [
  'SHA2-128s',
  'SHA2-128f',
  'SHA2-192s',
  'SHA2-192f',
  'SHA2-256s',
  'SHA2-256f',
  'SHAKE-128s',
  'SHAKE-128f',
  'SHAKE-192s',
  'SHAKE-192f',
  'SHAKE-256s',
  'SHAKE-256f',
];

const SLH_DSA_OID_PREFIX = '2.16.840.1.101.3.4.3.';
const SLH_DSA_FIRST_ARC = 20;

const NAMED_CURVES: Record<string, { name: string; size: number }> = {
  '1.2.840.10045.3.1.7': { name: 'P-256', size: 256 },
  '1.3.132.0.34': { name: 'P-384', size: 384 },
  '1.3.132.0.35': { name: 'P-521', size: 521 },
  '1.3.132.0.10': { name: 'secp256k1', size: 256 },
};

function describeSlhDsa(oid: string): string | null {
  if (!oid.startsWith(SLH_DSA_OID_PREFIX)) {
    return null;
  }
  const arc = Number(oid.slice(SLH_DSA_OID_PREFIX.length));
  const parameterSet = SLH_DSA_PARAMETER_SETS[arc - SLH_DSA_FIRST_ARC];
  return parameterSet === undefined ? null : `SLH-DSA-${parameterSet}`;
}

export function describePublicKeyAlgorithm(oid: string): PublicKeyAlgorithm {
  const known = PUBLIC_KEY_ALGORITHMS[oid];
  if (known !== undefined) {
    return known;
  }
  const slhDsaName = describeSlhDsa(oid);
  if (slhDsaName !== null) {
    return { name: slhDsaName, quantumSafe: true };
  }
  return { name: `Unknown (${oid})`, quantumSafe: false };
}

export function describeSignatureAlgorithm(oid: string): SignatureAlgorithm {
  const known = SIGNATURE_ALGORITHMS[oid];
  if (known !== undefined) {
    return known;
  }
  const slhDsaName = describeSlhDsa(oid);
  if (slhDsaName !== null) {
    return { name: slhDsaName, hash: null, quantumSafe: true };
  }
  return { name: `Unknown (${oid})`, hash: null, quantumSafe: false };
}

export function describeNamedCurve(oid: string): { name: string; size: number } | null {
  return NAMED_CURVES[oid] ?? null;
}

export function isKnownAlgorithm(name: string): boolean {
  return !name.startsWith('Unknown (');
}

export function symmetricKeyBitsFromCipher(cipherName: string): number | null {
  const normalized = cipherName.toUpperCase().replaceAll('-', '_');
  if (normalized.includes('CHACHA20')) {
    return 256;
  }
  if (normalized.includes('3DES') || normalized.includes('DES_CBC3')) {
    return 112;
  }
  const match = /(?:AES|CAMELLIA|ARIA)_?(128|192|256)/.exec(normalized);
  return match?.[1] === undefined ? null : Number(match[1]);
}

export const POST_QUANTUM_KEY_EXCHANGE_GROUPS = [
  'X25519MLKEM768',
  'SecP256r1MLKEM768',
  'SecP384r1MLKEM1024',
  'MLKEM768',
  'MLKEM1024',
] as const;

const DNSSEC_ALGORITHMS: Record<number, string> = {
  1: 'RSA/MD5',
  3: 'DSA/SHA-1',
  5: 'RSA/SHA-1',
  6: 'DSA-NSEC3-SHA1',
  7: 'RSASHA1-NSEC3-SHA1',
  8: 'RSA/SHA-256',
  10: 'RSA/SHA-512',
  12: 'GOST R 34.10-2001',
  13: 'ECDSA P-256/SHA-256',
  14: 'ECDSA P-384/SHA-384',
  15: 'Ed25519',
  16: 'Ed448',
};

export function describeDnssecAlgorithm(algorithm: number): string {
  return DNSSEC_ALGORITHMS[algorithm] ?? `Algorithm ${algorithm}`;
}

export const WEAK_DNSSEC_ALGORITHMS: ReadonlySet<number> = new Set([1, 3, 5, 6, 7, 12]);
