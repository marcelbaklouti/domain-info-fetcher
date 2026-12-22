import { WEAK_DNSSEC_ALGORITHMS } from './algorithms.js';
import {
  SEVERITIES,
  type CertificateInfo,
  type DnsInfo,
  type EmailInfo,
  type Finding,
  type Grade,
  type HttpInfo,
  type PostQuantumAssessment,
  type RegistrationInfo,
  type Score,
  type Severity,
  type TlsInfo,
} from './types.js';
import { POST_QUANTUM_GUIDE_URL } from './version.js';

const SEVERITY_PENALTIES: Record<Severity, number> = {
  info: 0,
  low: 3,
  medium: 10,
  high: 20,
  critical: 40,
};

const MINIMUM_RSA_KEY_BITS = 2048;
const MINIMUM_HSTS_MAX_AGE = 15552000;
const CERTIFICATE_EXPIRY_HIGH_DAYS = 14;
const CERTIFICATE_EXPIRY_MEDIUM_DAYS = 30;
const CERTIFICATE_EXPIRY_HIGH_LIFETIME_SHARE = 1 / 6;
const CERTIFICATE_EXPIRY_MEDIUM_LIFETIME_SHARE = 1 / 3;
const MILLISECONDS_PER_DAY = 86400000;
const DOMAIN_EXPIRY_HIGH_DAYS = 30;
const DOMAIN_EXPIRY_MEDIUM_DAYS = 60;
const WEAK_SIGNATURE_HASHES = new Set(['MD5', 'SHA-1']);

export function severityRank(severity: Severity): number {
  return SEVERITIES.indexOf(severity);
}

export function certificateExpiryThresholds(certificate: CertificateInfo): {
  mediumDays: number;
  highDays: number;
} {
  const lifetimeDays =
    (Date.parse(certificate.validTo) - Date.parse(certificate.validFrom)) / MILLISECONDS_PER_DAY;
  if (!Number.isFinite(lifetimeDays) || lifetimeDays <= 0) {
    return { mediumDays: CERTIFICATE_EXPIRY_MEDIUM_DAYS, highDays: CERTIFICATE_EXPIRY_HIGH_DAYS };
  }
  return {
    mediumDays: Math.min(
      CERTIFICATE_EXPIRY_MEDIUM_DAYS,
      Math.floor(lifetimeDays * CERTIFICATE_EXPIRY_MEDIUM_LIFETIME_SHARE)
    ),
    highDays: Math.min(
      CERTIFICATE_EXPIRY_HIGH_DAYS,
      Math.floor(lifetimeDays * CERTIFICATE_EXPIRY_HIGH_LIFETIME_SHARE)
    ),
  };
}

function auditCertificate(tls: TlsInfo): Finding[] {
  const findings: Finding[] = [];
  const { certificate } = tls;
  const expiryThresholds = certificateExpiryThresholds(certificate);
  if (certificate.expired) {
    findings.push({
      id: 'certificate.expired',
      category: 'certificate',
      severity: 'critical',
      title: 'Certificate has expired',
      detail: `The certificate expired on ${certificate.validTo} (${Math.abs(certificate.daysRemaining)} days ago).`,
      recommendation: 'Renew the certificate immediately and automate renewal.',
    });
  } else if (certificate.notYetValid) {
    findings.push({
      id: 'certificate.not-yet-valid',
      category: 'certificate',
      severity: 'critical',
      title: 'Certificate is not valid yet',
      detail: `The certificate becomes valid on ${certificate.validFrom}.`,
      recommendation: 'Check the server clock and the issued certificate.',
    });
  } else if (certificate.daysRemaining <= expiryThresholds.mediumDays) {
    findings.push({
      id: 'certificate.expiring-soon',
      category: 'certificate',
      severity: certificate.daysRemaining <= expiryThresholds.highDays ? 'high' : 'medium',
      title: 'Certificate expires soon',
      detail: `The certificate expires in ${certificate.daysRemaining} days (${certificate.validTo}).`,
      recommendation: 'Renew the certificate and verify that automated renewal works.',
    });
  }
  if (!tls.hostnameMatches) {
    findings.push({
      id: 'certificate.hostname-mismatch',
      category: 'certificate',
      severity: 'high',
      title: 'Certificate does not match the host name',
      detail: `The certificate is issued for ${certificate.subjectAltNames.join(', ') || (certificate.commonName ?? 'an unknown name')}, not for ${tls.host}.`,
      recommendation:
        'Issue a certificate that lists this host name as a subject alternative name.',
    });
  }
  const untrustedForOtherReason =
    !tls.trusted && tls.hostnameMatches && !certificate.expired && !certificate.notYetValid;
  if (untrustedForOtherReason) {
    findings.push({
      id: 'certificate.untrusted',
      category: 'certificate',
      severity: 'high',
      title: 'Certificate chain is not trusted',
      detail: `Chain validation failed with ${tls.trustError ?? 'an unknown error'}.`,
      recommendation:
        'Use a certificate from a publicly trusted certificate authority and serve the full intermediate chain.',
    });
  }
  const isWeakRsaKey =
    certificate.publicKey.algorithm.startsWith('RSA') &&
    certificate.publicKey.size !== null &&
    certificate.publicKey.size < MINIMUM_RSA_KEY_BITS;
  if (isWeakRsaKey) {
    findings.push({
      id: 'certificate.weak-key',
      category: 'certificate',
      severity: 'high',
      title: 'Certificate key is too short',
      detail: `The certificate uses a ${certificate.publicKey.size}-bit RSA key.`,
      recommendation: 'Reissue the certificate with ECDSA P-256 or at least RSA 2048.',
    });
  }
  if (
    certificate.signature.hash !== null &&
    WEAK_SIGNATURE_HASHES.has(certificate.signature.hash)
  ) {
    findings.push({
      id: 'certificate.weak-signature',
      category: 'certificate',
      severity: 'high',
      title: 'Certificate is signed with a broken hash algorithm',
      detail: `The certificate signature uses ${certificate.signature.algorithm}.`,
      recommendation: 'Reissue the certificate with a SHA-256 or stronger signature.',
    });
  }
  return findings;
}

function auditProtocols(tls: TlsInfo): Finding[] {
  const findings: Finding[] = [];
  const supported = tls.supportedProtocols;
  if (supported === null) {
    return findings;
  }
  const legacyProtocols = (['TLSv1', 'TLSv1.1'] as const).filter(
    (version) => supported[version] === true
  );
  if (legacyProtocols.length > 0) {
    findings.push({
      id: 'tls.legacy-protocol',
      category: 'tls',
      severity: 'medium',
      title: 'Deprecated TLS versions are enabled',
      detail: `The server accepts ${legacyProtocols.join(' and ')}, which are deprecated by RFC 8996.`,
      recommendation: 'Disable TLS 1.0 and TLS 1.1 and allow only TLS 1.2 and TLS 1.3.',
    });
  }
  if (supported['TLSv1.3'] === false) {
    findings.push({
      id: 'tls.no-tls13',
      category: 'tls',
      severity: 'low',
      title: 'TLS 1.3 is not supported',
      detail: 'The server does not accept TLS 1.3 connections.',
      recommendation: 'Enable TLS 1.3 for better performance, privacy and post-quantum readiness.',
    });
  }
  return findings;
}

function auditPostQuantum(postQuantum: PostQuantumAssessment): Finding[] {
  return postQuantum.notices.map((notice) => ({
    id: notice.id,
    category: 'post-quantum',
    severity: notice.severity,
    title: notice.title,
    detail: notice.detail,
    recommendation: `${notice.migration.join(' ')} Guide: ${POST_QUANTUM_GUIDE_URL}`,
  }));
}

function auditHttp(http: HttpInfo): Finding[] {
  const findings: Finding[] = [];
  const { securityHeaders } = http;
  if (http.status >= 500) {
    findings.push({
      id: 'http.server-error',
      category: 'http',
      severity: 'medium',
      title: 'Server responds with an error',
      detail: `${http.finalUrl} answered with HTTP ${http.status}.`,
      recommendation: 'Check the application and server logs.',
    });
  }
  if (http.plainHttp.reachable && http.plainHttp.redirectsToHttps === false) {
    findings.push({
      id: 'http.no-https-redirect',
      category: 'http',
      severity: 'medium',
      title: 'Plain HTTP is not redirected to HTTPS',
      detail: `The HTTP endpoint answered with status ${http.plainHttp.status ?? 'unknown'} instead of redirecting to HTTPS.`,
      recommendation: 'Redirect every HTTP request to HTTPS with a 301 or 308 response.',
    });
  }
  if (http.finalUrl.startsWith('http://')) {
    findings.push({
      id: 'http.downgrade-redirect',
      category: 'http',
      severity: 'high',
      title: 'HTTPS redirects to plain HTTP',
      detail: `The redirect chain ends at ${http.finalUrl}.`,
      recommendation: 'Never redirect from HTTPS to an unencrypted URL.',
    });
  }
  const strictTransportSecurity = securityHeaders.strictTransportSecurity;
  if (strictTransportSecurity === null) {
    findings.push({
      id: 'http.hsts-missing',
      category: 'http',
      severity: 'medium',
      title: 'Strict-Transport-Security header is missing',
      detail: 'Browsers are not told to use HTTPS only, which allows downgrade attacks.',
      recommendation:
        'Send "Strict-Transport-Security: max-age=31536000; includeSubDomains" on every HTTPS response.',
    });
  } else if (
    strictTransportSecurity.maxAge === null ||
    strictTransportSecurity.maxAge < MINIMUM_HSTS_MAX_AGE
  ) {
    findings.push({
      id: 'http.hsts-short-max-age',
      category: 'http',
      severity: 'low',
      title: 'Strict-Transport-Security max-age is too short',
      detail: `The header is "${strictTransportSecurity.raw}".`,
      recommendation: 'Use a max-age of at least 15552000 seconds (180 days), ideally one year.',
    });
  }
  if (securityHeaders.contentSecurityPolicy === null) {
    findings.push({
      id: 'http.csp-missing',
      category: 'http',
      severity: 'low',
      title: 'Content-Security-Policy header is missing',
      detail:
        'Without a content security policy the browser cannot limit script and content sources.',
      recommendation: 'Define a Content-Security-Policy that fits the application.',
    });
  }
  if (securityHeaders.xContentTypeOptions?.toLowerCase() !== 'nosniff') {
    findings.push({
      id: 'http.content-type-options-missing',
      category: 'http',
      severity: 'low',
      title: 'X-Content-Type-Options header is missing',
      detail: 'Browsers may guess content types, which enables MIME confusion attacks.',
      recommendation: 'Send "X-Content-Type-Options: nosniff".',
    });
  }
  const hasFrameAncestors = /frame-ancestors/i.test(securityHeaders.contentSecurityPolicy ?? '');
  if (securityHeaders.xFrameOptions === null && !hasFrameAncestors) {
    findings.push({
      id: 'http.frame-protection-missing',
      category: 'http',
      severity: 'low',
      title: 'Clickjacking protection is missing',
      detail: 'Neither X-Frame-Options nor a CSP frame-ancestors directive is set.',
      recommendation:
        'Send "Content-Security-Policy: frame-ancestors \'self\'" or "X-Frame-Options: DENY".',
    });
  }
  if (securityHeaders.referrerPolicy === null) {
    findings.push({
      id: 'http.referrer-policy-missing',
      category: 'http',
      severity: 'info',
      title: 'Referrer-Policy header is missing',
      detail: 'The browser default decides how much referrer information is shared.',
      recommendation: 'Send "Referrer-Policy: strict-origin-when-cross-origin" or stricter.',
    });
  }
  const versionDisclosure = [http.server, http.poweredBy].find(
    (value) => value !== null && /\d+\.\d+/.test(value)
  );
  if (versionDisclosure !== undefined && versionDisclosure !== null) {
    findings.push({
      id: 'http.version-disclosure',
      category: 'http',
      severity: 'info',
      title: 'Server software version is disclosed',
      detail: `A response header reveals "${versionDisclosure}".`,
      recommendation: 'Remove version numbers from the Server and X-Powered-By headers.',
    });
  }
  return findings;
}

function auditDns(dns: DnsInfo): Finding[] {
  const findings: Finding[] = [];
  if (!dns.exists) {
    return [
      {
        id: 'dns.nonexistent',
        category: 'dns',
        severity: 'critical',
        title: 'Domain name does not exist in DNS',
        detail: `The resolver answered NXDOMAIN for ${dns.name}.`,
        recommendation:
          'Check the spelling, the registration status and the name server delegation of the domain.',
      },
    ];
  }
  if (dns.a.length === 0 && dns.aaaa.length === 0 && dns.cname === null) {
    findings.push({
      id: 'dns.no-address',
      category: 'dns',
      severity: 'low',
      title: 'Host has no address records',
      detail: `${dns.name} has no A, AAAA or CNAME record.`,
      recommendation: 'Add address records if the host should be reachable.',
    });
  } else if (dns.aaaa.length === 0 && dns.a.length > 0) {
    findings.push({
      id: 'dns.no-ipv6',
      category: 'dns',
      severity: 'info',
      title: 'Host is not reachable over IPv6',
      detail: `${dns.name} has no AAAA record.`,
      recommendation: 'Publish AAAA records if the hosting platform supports IPv6.',
    });
  }
  if (dns.ns.length === 1) {
    findings.push({
      id: 'dns.single-name-server',
      category: 'dns',
      severity: 'low',
      title: 'Zone has a single name server',
      detail: `${dns.zone} is served by ${dns.ns[0] ?? 'one name server'} only.`,
      recommendation: 'Use at least two name servers in different networks.',
    });
  }
  if (dns.caa.records.length === 0) {
    findings.push({
      id: 'dns.caa-missing',
      category: 'dns',
      severity: 'low',
      title: 'No CAA record restricts certificate issuance',
      detail: 'Any certificate authority may issue certificates for this domain.',
      recommendation: 'Publish CAA records that list the certificate authorities you use.',
    });
  }
  if (dns.dnssec.status === 'unsigned') {
    findings.push({
      id: 'dns.dnssec-unsigned',
      category: 'dns',
      severity: 'low',
      title: 'Zone is not signed with DNSSEC',
      detail: `No DS record exists for ${dns.zone}, so DNS answers cannot be validated.`,
      recommendation:
        'Enable DNSSEC at the DNS provider and publish the DS record at the registrar.',
    });
  }
  const weakAlgorithms = dns.dnssec.ds.filter((record) =>
    WEAK_DNSSEC_ALGORITHMS.has(record.algorithm)
  );
  if (weakAlgorithms.length > 0) {
    findings.push({
      id: 'dns.dnssec-weak-algorithm',
      category: 'dns',
      severity: 'medium',
      title: 'DNSSEC uses a deprecated algorithm',
      detail: `The zone is signed with ${[...new Set(weakAlgorithms.map((record) => record.algorithmName))].join(', ')}.`,
      recommendation: 'Roll the zone over to ECDSA P-256 (algorithm 13) or Ed25519 (algorithm 15).',
    });
  }
  return findings;
}

function auditEmail(email: EmailInfo): Finding[] {
  const findings: Finding[] = [];
  const { spf, dmarc } = email;
  if (spf.recordCount === 0) {
    findings.push({
      id: 'email.spf-missing',
      category: 'email',
      severity: 'medium',
      title: 'No SPF record',
      detail: `${email.domain} does not publish an SPF policy, so anyone can send mail in its name.`,
      recommendation: 'Publish an SPF record. For a domain that sends no mail use "v=spf1 -all".',
    });
  } else if (spf.recordCount > 1) {
    findings.push({
      id: 'email.spf-multiple',
      category: 'email',
      severity: 'medium',
      title: 'Multiple SPF records',
      detail: `${email.domain} publishes ${spf.recordCount} SPF records, which makes SPF evaluation fail.`,
      recommendation: 'Merge all SPF mechanisms into one TXT record.',
    });
  } else if (spf.allQualifier === '+') {
    findings.push({
      id: 'email.spf-permissive',
      category: 'email',
      severity: 'high',
      title: 'SPF record allows every sender',
      detail: `The SPF record "${spf.record ?? ''}" ends in "+all".`,
      recommendation: 'End the SPF record with "-all" or "~all".',
    });
  } else if (spf.allQualifier === '?' || (spf.allQualifier === null && spf.redirect === null)) {
    findings.push({
      id: 'email.spf-neutral',
      category: 'email',
      severity: 'low',
      title: 'SPF record does not reject unknown senders',
      detail: `The SPF record "${spf.record ?? ''}" has no restrictive "all" mechanism.`,
      recommendation: 'End the SPF record with "-all" or "~all".',
    });
  }
  if (dmarc.record === null) {
    findings.push({
      id: 'email.dmarc-missing',
      category: 'email',
      severity: 'medium',
      title: 'No DMARC record',
      detail: `No DMARC policy is published for ${email.domain}.`,
      recommendation:
        'Publish a DMARC record at _dmarc, start with "p=none" plus reporting, then move to "p=quarantine" or "p=reject".',
    });
  } else {
    const inheritedFromParent =
      dmarc.foundAt !== null && dmarc.foundAt !== `_dmarc.${email.domain}`;
    const effectivePolicy =
      inheritedFromParent && dmarc.subdomainPolicy !== null ? dmarc.subdomainPolicy : dmarc.policy;
    if (effectivePolicy === null) {
      findings.push({
        id: 'email.dmarc-invalid',
        category: 'email',
        severity: 'medium',
        title: 'DMARC record has no policy',
        detail: `The DMARC record "${dmarc.record}" has no valid "p=" tag, so receivers ignore it.`,
        recommendation: 'Add a policy tag such as "p=quarantine" or "p=reject".',
      });
    } else if (effectivePolicy === 'none') {
      findings.push({
        id: 'email.dmarc-policy-none',
        category: 'email',
        severity: 'low',
        title: 'DMARC policy does not block spoofed mail',
        detail:
          inheritedFromParent && dmarc.subdomainPolicy !== null
            ? `The DMARC record at ${dmarc.foundAt ?? 'the parent domain'} sets "sp=none" for subdomains, which only monitors.`
            : 'The DMARC policy is "p=none", which only monitors.',
        recommendation: 'Move to "quarantine" or "reject" once reports look clean.',
      });
    } else if (dmarc.percentage !== null && dmarc.percentage < 100) {
      findings.push({
        id: 'email.dmarc-partial',
        category: 'email',
        severity: 'low',
        title: 'DMARC policy applies to a part of the mail only',
        detail: `The DMARC record sets "pct=${dmarc.percentage}", so the policy is not applied to all spoofed mail.`,
        recommendation: 'Raise "pct" to 100 or remove the tag.',
      });
    }
  }
  for (const selector of email.dkim) {
    if (selector.keyBits !== null && selector.keyType === 'rsa' && selector.keyBits < 2048) {
      findings.push({
        id: 'email.dkim-weak-key',
        category: 'email',
        severity: selector.keyBits < 1024 ? 'high' : 'low',
        title: 'DKIM key is short',
        detail: `DKIM selector "${selector.selector}" uses a ${selector.keyBits}-bit RSA key.`,
        recommendation: 'Rotate the DKIM key to RSA 2048 or Ed25519.',
      });
    }
  }
  const receivesMail = email.mx.length > 0 && !email.nullMx;
  if (receivesMail && email.mtaSts.record === null) {
    findings.push({
      id: 'email.mta-sts-missing',
      category: 'email',
      severity: 'info',
      title: 'MTA-STS is not configured',
      detail: 'Inbound mail transport encryption is opportunistic and can be downgraded.',
      recommendation: 'Publish an MTA-STS policy and a TLS-RPT record.',
    });
  }
  return findings;
}

function auditRegistration(registration: RegistrationInfo): Finding[] {
  const findings: Finding[] = [];
  const { daysUntilExpiry } = registration;
  if (daysUntilExpiry !== null && daysUntilExpiry < 0) {
    findings.push({
      id: 'registration.expired',
      category: 'registration',
      severity: 'critical',
      title: 'Domain registration has expired',
      detail: `The registration expired on ${registration.expiresAt ?? 'an unknown date'}.`,
      recommendation: 'Renew the domain at the registrar immediately.',
    });
  } else if (daysUntilExpiry !== null && daysUntilExpiry <= DOMAIN_EXPIRY_MEDIUM_DAYS) {
    findings.push({
      id: 'registration.expiring-soon',
      category: 'registration',
      severity: daysUntilExpiry <= DOMAIN_EXPIRY_HIGH_DAYS ? 'high' : 'medium',
      title: 'Domain registration expires soon',
      detail: `The registration expires in ${daysUntilExpiry} days (${registration.expiresAt ?? ''}).`,
      recommendation: 'Renew the domain and enable automatic renewal.',
    });
  }
  const normalizedStatuses = registration.statuses.map((status) =>
    status.toLowerCase().replaceAll(' ', '')
  );
  const hasStatuses = normalizedStatuses.length > 0;
  const transferLocked = normalizedStatuses.some((status) => status.includes('transferprohibited'));
  if (hasStatuses && !transferLocked && registration.source === 'rdap') {
    findings.push({
      id: 'registration.no-transfer-lock',
      category: 'registration',
      severity: 'info',
      title: 'Domain has no transfer lock',
      detail: 'The registration does not carry a "transfer prohibited" status.',
      recommendation: 'Enable the registrar lock to protect against unauthorized transfers.',
    });
  }
  return findings;
}

export interface AuditInput {
  tls: TlsInfo | null;
  http: HttpInfo | null;
  dns: DnsInfo | null;
  email: EmailInfo | null;
  registration: RegistrationInfo | null;
  postQuantum: PostQuantumAssessment | null;
}

export function auditDomain(input: AuditInput): Finding[] {
  const findings = [
    ...(input.tls === null ? [] : [...auditCertificate(input.tls), ...auditProtocols(input.tls)]),
    ...(input.postQuantum === null ? [] : auditPostQuantum(input.postQuantum)),
    ...(input.http === null ? [] : auditHttp(input.http)),
    ...(input.dns === null ? [] : auditDns(input.dns)),
    ...(input.email === null ? [] : auditEmail(input.email)),
    ...(input.registration === null ? [] : auditRegistration(input.registration)),
  ];
  return findings.sort((left, right) => severityRank(right.severity) - severityRank(left.severity));
}

export function gradeForScore(value: number): Grade {
  if (value >= 90) {
    return 'A';
  }
  if (value >= 80) {
    return 'B';
  }
  if (value >= 65) {
    return 'C';
  }
  if (value >= 50) {
    return 'D';
  }
  return 'F';
}

export function calculateScore(findings: readonly Finding[]): Score {
  const penalty = findings.reduce(
    (total, finding) => total + SEVERITY_PENALTIES[finding.severity],
    0
  );
  const value = Math.max(0, 100 - penalty);
  return { value, grade: gradeForScore(value) };
}
