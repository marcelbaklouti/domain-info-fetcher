import { isKnownAlgorithm, WEAK_DNSSEC_ALGORITHMS } from './algorithms.js';
import type {
  DnsInfo,
  PostQuantumAssessment,
  PostQuantumNotice,
  PostQuantumStatus,
  TlsInfo,
} from './types.js';
import { POST_QUANTUM_GUIDE_URL } from './version.js';

function assessKeyExchange(tls: TlsInfo): PostQuantumAssessment['keyExchange'] {
  const classicalGroup =
    tls.keyExchange === null || tls.keyExchange.type.startsWith('ML-KEM')
      ? null
      : (tls.keyExchange.name ?? tls.keyExchange.type);
  if (tls.postQuantumProbe.supportedGroups.length > 0) {
    return {
      status: 'post-quantum',
      supportedGroups: tls.postQuantumProbe.supportedGroups,
      classicalGroup,
      reason: null,
    };
  }
  if (tls.postQuantumProbe.tested) {
    return { status: 'classical', supportedGroups: [], classicalGroup, reason: null };
  }
  return {
    status: 'unknown',
    supportedGroups: [],
    classicalGroup,
    reason: tls.postQuantumProbe.reason,
  };
}

function assessAuthentication(tls: TlsInfo): PostQuantumAssessment['authentication'] {
  const algorithms = new Set<string>();
  let everyAlgorithmKnown = true;
  let everyAlgorithmQuantumSafe = true;
  const trustAnchorIndex = tls.chain.length > 1 ? tls.chain.length - 1 : -1;
  tls.chain.forEach((certificate, index) => {
    const { publicKey, signature } = certificate;
    algorithms.add(
      [publicKey.algorithm, publicKey.curve].filter((part) => part !== null).join(' ')
    );
    everyAlgorithmKnown &&= publicKey.oid !== null && isKnownAlgorithm(publicKey.algorithm);
    everyAlgorithmQuantumSafe &&= publicKey.quantumSafe;
    const signatureIsVerified = !(index === trustAnchorIndex && certificate.selfSigned);
    if (signatureIsVerified) {
      everyAlgorithmKnown &&= signature.oid !== null && isKnownAlgorithm(signature.algorithm);
      everyAlgorithmQuantumSafe &&= signature.quantumSafe;
    }
  });
  return {
    status: !everyAlgorithmKnown
      ? 'unknown'
      : everyAlgorithmQuantumSafe
        ? 'post-quantum'
        : 'classical',
    algorithms: [...algorithms],
  };
}

function assessSymmetric(tls: TlsInfo): PostQuantumAssessment['symmetric'] {
  const keyBits = tls.cipher.symmetricKeyBits;
  return {
    status: keyBits === null ? 'unknown' : keyBits >= 256 ? 'adequate' : 'reduced-margin',
    cipher: tls.cipher.standardName,
    keyBits,
  };
}

function buildNotices(
  tls: TlsInfo,
  dns: DnsInfo | null,
  keyExchange: PostQuantumAssessment['keyExchange'],
  authentication: PostQuantumAssessment['authentication'],
  symmetric: PostQuantumAssessment['symmetric']
): PostQuantumNotice[] {
  const notices: PostQuantumNotice[] = [];
  const supportsTlsThirteen =
    tls.protocol === 'TLSv1.3' || tls.supportedProtocols?.['TLSv1.3'] === true;
  if (!supportsTlsThirteen) {
    notices.push({
      id: 'pq.tls13-required',
      component: 'protocol',
      severity: 'medium',
      title: 'TLS 1.3 is required for post-quantum key exchange',
      detail: `The server negotiated ${tls.protocol ?? 'an unknown protocol'}. Post-quantum hybrid key exchange groups are only defined for TLS 1.3.`,
      migration: [
        'Enable TLS 1.3 on the web server, load balancer or CDN.',
        'Then enable the hybrid group X25519MLKEM768 as described in the migration guide.',
      ],
    });
  }
  if (keyExchange.status === 'classical') {
    notices.push({
      id: 'pq.key-exchange-classical',
      component: 'key-exchange',
      severity: 'medium',
      title: 'Key exchange is not post-quantum secure',
      detail: `The server only offers classical key exchange${keyExchange.classicalGroup === null ? '' : ` (${keyExchange.classicalGroup})`}. Traffic recorded today can be decrypted once a sufficiently large quantum computer exists ("harvest now, decrypt later").`,
      migration: [
        'Upgrade the TLS termination point to a library with ML-KEM support (OpenSSL 3.5+, BoringSSL, AWS-LC, Go 1.24+).',
        'Enable the hybrid group X25519MLKEM768 and prefer it over X25519.',
        'Keep X25519 and P-256 enabled as fallback for older clients.',
        'Run this check again to confirm that the hybrid group is negotiated.',
      ],
    });
  }
  if (keyExchange.status === 'unknown') {
    notices.push({
      id: 'pq.key-exchange-untested',
      component: 'key-exchange',
      severity: 'info',
      title: 'Post-quantum key exchange could not be tested',
      detail: keyExchange.reason ?? 'The post-quantum probe did not produce a result.',
      migration: [
        'Run the check again on Node.js 22.20 or newer (OpenSSL 3.5) with the post-quantum probe enabled.',
      ],
    });
  }
  if (authentication.status === 'classical') {
    notices.push({
      id: 'pq.certificate-classical',
      component: 'certificate',
      severity: 'info',
      title: 'Certificate chain uses classical signatures',
      detail: `The certificate chain relies on ${authentication.algorithms.join(', ')}. These signatures can be forged by a future quantum computer. This does not expose traffic recorded today, and publicly trusted certificate authorities are only starting to offer post-quantum certificates.`,
      migration: [
        'Keep certificate lifetimes short and automate renewal (ACME) so that algorithms can be switched quickly.',
        'Track when your certificate authority offers ML-DSA (FIPS 204) or hybrid certificates.',
        'Inventory every place where the current key type is pinned or hard-coded.',
      ],
    });
  }
  if (symmetric.status === 'reduced-margin') {
    notices.push({
      id: 'pq.symmetric-reduced-margin',
      component: 'symmetric',
      severity: 'info',
      title: 'Symmetric cipher has a reduced post-quantum security margin',
      detail: `${symmetric.cipher ?? 'The negotiated cipher'} uses ${symmetric.keyBits ?? 'unknown'}-bit keys. Grover's algorithm reduces the effective strength of symmetric keys, so 256-bit ciphers are recommended for long-term confidentiality.`,
      migration: [
        'Prefer TLS_AES_256_GCM_SHA384 or TLS_CHACHA20_POLY1305_SHA256 in the server cipher order.',
      ],
    });
  }
  if (dns?.dnssec.status === 'signed') {
    const algorithmNames = [...new Set(dns.dnssec.ds.map((record) => record.algorithmName))];
    const usesWeakAlgorithm = dns.dnssec.ds.some((record) =>
      WEAK_DNSSEC_ALGORITHMS.has(record.algorithm)
    );
    notices.push({
      id: 'pq.dnssec-classical',
      component: 'dnssec',
      severity: 'info',
      title: 'DNSSEC signatures are not post-quantum secure',
      detail: `The zone is signed with ${algorithmNames.join(', ')}. No post-quantum DNSSEC algorithm is standardized yet, so this applies to every signed zone today.`,
      migration: [
        usesWeakAlgorithm
          ? 'Move away from SHA-1 based algorithms to ECDSA P-256 (algorithm 13) or Ed25519 (algorithm 15) now.'
          : 'Keep using ECDSA P-256 or Ed25519 and make sure algorithm rollovers are automated.',
        'Follow the IETF work on post-quantum DNSSEC algorithms and plan an algorithm rollover once one is standardized.',
      ],
    });
  }
  return notices;
}

function summarize(
  status: PostQuantumStatus,
  authentication: PostQuantumAssessment['authentication']
): string {
  switch (status) {
    case 'safe':
      return 'Key exchange and certificates are post-quantum secure.';
    case 'partial':
      return authentication.status === 'unknown'
        ? 'Key exchange is post-quantum secure, the certificate algorithms could not be classified.'
        : 'Key exchange is post-quantum secure, certificates still use classical signatures.';
    case 'vulnerable':
      return 'Not post-quantum secure: the key exchange is classical only.';
    case 'unknown':
      return 'Post-quantum readiness could not be determined.';
  }
}

export function assessPostQuantum(tls: TlsInfo, dns: DnsInfo | null): PostQuantumAssessment {
  const keyExchange = assessKeyExchange(tls);
  const authentication = assessAuthentication(tls);
  const symmetric = assessSymmetric(tls);
  let status: PostQuantumStatus = 'unknown';
  if (keyExchange.status === 'classical') {
    status = 'vulnerable';
  } else if (keyExchange.status === 'post-quantum') {
    status = authentication.status === 'post-quantum' ? 'safe' : 'partial';
  }
  return {
    status,
    summary: summarize(status, authentication),
    keyExchange,
    authentication,
    symmetric,
    notices: buildNotices(tls, dns, keyExchange, authentication, symmetric),
    migrationGuideUrl: POST_QUANTUM_GUIDE_URL,
  };
}
