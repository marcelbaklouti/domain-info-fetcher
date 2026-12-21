export const SECTIONS = ['tls', 'http', 'dns', 'email', 'registration', 'agent'] as const;

export type Section = (typeof SECTIONS)[number];

export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;

export type Severity = (typeof SEVERITIES)[number];

export type RegistrationSource = 'auto' | 'rdap' | 'whois';

export interface FetchOptions {
  sections?: readonly Section[];
  timeout?: number;
  retries?: number;
  retryDelay?: number;
  signal?: AbortSignal;
  headers?: Record<string, string>;
  userAgent?: string;
  followRedirects?: boolean;
  maxRedirects?: number;
  dnsServers?: readonly string[];
  resolveTo?: string;
  ca?: string | readonly string[];
  ports?: { https?: number; http?: number };
  probeProtocols?: boolean;
  probePostQuantum?: boolean;
  dkimSelectors?: readonly string[];
  registrationSource?: RegistrationSource;
  rdapBaseUrl?: string;
  whoisServer?: string;
  cache?: boolean;
  cacheTtl?: number;
  includeRaw?: boolean;
  now?: Date;
}

export interface DomainName {
  input: string;
  ascii: string;
  unicode: string;
  registrableDomain: string;
  subdomain: string | null;
  publicSuffix: string;
  isIcann: boolean;
}

export interface PublicKeyInfo {
  algorithm: string;
  oid: string | null;
  size: number | null;
  curve: string | null;
  quantumSafe: boolean;
}

export interface SignatureInfo {
  algorithm: string;
  oid: string | null;
  hash: string | null;
  quantumSafe: boolean;
}

export interface CertificateInfo {
  subject: Record<string, string>;
  issuer: Record<string, string>;
  commonName: string | null;
  issuerName: string | null;
  subjectAltNames: string[];
  serialNumber: string;
  validFrom: string;
  validTo: string;
  daysRemaining: number;
  expired: boolean;
  notYetValid: boolean;
  fingerprintSha256: string;
  isCertificateAuthority: boolean;
  selfSigned: boolean;
  publicKey: PublicKeyInfo;
  signature: SignatureInfo;
  pem?: string;
}

export const TLS_PROTOCOL_VERSIONS = ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'] as const;

export type TlsProtocolVersion = (typeof TLS_PROTOCOL_VERSIONS)[number];

export interface KeyExchangeInfo {
  type: string;
  name: string | null;
  size: number | null;
}

export interface PostQuantumProbe {
  tested: boolean;
  supportedGroups: string[];
  reason: string | null;
}

export interface TlsInfo {
  host: string;
  port: number;
  remoteAddress: string | null;
  protocol: string | null;
  cipher: { name: string; standardName: string; symmetricKeyBits: number | null };
  keyExchange: KeyExchangeInfo | null;
  alpnProtocol: string | null;
  trusted: boolean;
  trustError: string | null;
  hostnameMatches: boolean;
  certificate: CertificateInfo;
  chain: CertificateInfo[];
  supportedProtocols: Record<TlsProtocolVersion, boolean | null> | null;
  postQuantumProbe: PostQuantumProbe;
  handshakeTimeMs: number;
}

export interface StrictTransportSecurity {
  raw: string;
  maxAge: number | null;
  includeSubDomains: boolean;
  preload: boolean;
}

export interface SecurityHeaders {
  strictTransportSecurity: StrictTransportSecurity | null;
  contentSecurityPolicy: string | null;
  contentSecurityPolicyReportOnly: string | null;
  xContentTypeOptions: string | null;
  xFrameOptions: string | null;
  referrerPolicy: string | null;
  permissionsPolicy: string | null;
  crossOriginOpenerPolicy: string | null;
  crossOriginResourcePolicy: string | null;
}

export interface RedirectHop {
  url: string;
  status: number;
  location: string;
}

export interface HttpInfo {
  url: string;
  finalUrl: string;
  status: number;
  statusText: string;
  httpVersion: string;
  server: string | null;
  poweredBy: string | null;
  redirects: RedirectHop[];
  headers: Record<string, string>;
  securityHeaders: SecurityHeaders;
  http3Advertised: boolean;
  plainHttp: {
    reachable: boolean;
    redirectsToHttps: boolean | null;
    status: number | null;
    location: string | null;
  };
  responseTimeMs: number;
}

export interface MxRecord {
  exchange: string;
  priority: number;
}

export interface SoaRecord {
  primaryNameServer: string;
  hostmaster: string;
  serial: number;
  refresh: number;
  retry: number;
  expire: number;
  minimumTtl: number;
}

export interface CaaRecord {
  critical: boolean;
  tag: string;
  value: string;
}

export interface HttpsRecord {
  priority: number;
  target: string;
  alpn: string[];
  port: number | null;
  encryptedClientHello: boolean;
  ipv4Hints: string[];
  ipv6Hints: string[];
}

export interface DsRecord {
  keyTag: number;
  algorithm: number;
  algorithmName: string;
  digestType: number;
}

export interface DnskeyRecord {
  flags: number;
  keySigningKey: boolean;
  algorithm: number;
  algorithmName: string;
}

export interface DnssecInfo {
  status: 'signed' | 'unsigned' | 'unknown';
  ds: DsRecord[];
  dnskeys: DnskeyRecord[];
  reason: string | null;
}

export interface DnsLookupError {
  record: string;
  name: string;
  code: string;
}

export interface DnsInfo {
  name: string;
  zone: string;
  exists: boolean;
  a: string[];
  aaaa: string[];
  cname: string | null;
  mx: MxRecord[];
  txt: string[];
  ns: string[];
  soa: SoaRecord | null;
  caa: { records: CaaRecord[]; foundAt: string | null };
  https: HttpsRecord[];
  dnssec: DnssecInfo;
  lookupErrors: DnsLookupError[];
}

export type SpfQualifier = '+' | '-' | '~' | '?';

export interface SpfInfo {
  record: string | null;
  recordCount: number;
  allQualifier: SpfQualifier | null;
  includes: string[];
  redirect: string | null;
}

export interface DmarcInfo {
  record: string | null;
  foundAt: string | null;
  policy: string | null;
  subdomainPolicy: string | null;
  percentage: number | null;
  aggregateReportUris: string[];
}

export interface DkimSelectorInfo {
  selector: string;
  keyType: string;
  keyBits: number | null;
  revoked: boolean;
}

export interface EmailInfo {
  domain: string;
  mx: MxRecord[];
  nullMx: boolean;
  spf: SpfInfo;
  dmarc: DmarcInfo;
  dkim: DkimSelectorInfo[];
  mtaSts: { record: string | null; id: string | null };
  tlsReporting: { record: string | null };
}

export interface RegistrationInfo {
  source: 'rdap' | 'whois';
  server: string;
  domain: string;
  registrar: string | null;
  registrarIanaId: string | null;
  registrarUrl: string | null;
  abuseEmail: string | null;
  createdAt: string | null;
  updatedAt: string | null;
  expiresAt: string | null;
  daysUntilExpiry: number | null;
  statuses: string[];
  nameServers: string[];
  dnssecSigned: boolean | null;
  registrant: { organization: string | null; country: string | null } | null;
  raw?: unknown;
}

export const AGENT_CHECK_CATEGORIES = [
  'discoverability',
  'contentAccessibility',
  'botAccessControl',
  'discovery',
  'commerce',
] as const;

export type AgentCheckCategory = (typeof AGENT_CHECK_CATEGORIES)[number];

export const AGENT_CHECK_IDS = [
  'robotsTxt',
  'sitemap',
  'linkHeaders',
  'dnsAid',
  'markdownNegotiation',
  'llmsTxt',
  'searchForAgents',
  'aiBotRules',
  'contentSignals',
  'webBotAuth',
  'mcpServerCard',
  'a2aAgentCard',
  'agentSkills',
  'webMcp',
  'apiCatalog',
  'oauthDiscovery',
  'oauthProtectedResource',
  'authMd',
  'ard',
  'personalAgentProtocol',
  'x402',
  'mpp',
  'ucp',
  'acp',
  'ap2',
] as const;

export type AgentCheckId = (typeof AGENT_CHECK_IDS)[number];

export type AgentCheckStatus = 'pass' | 'fail' | 'neutral' | 'unable';

export interface AgentCheck {
  id: AgentCheckId;
  category: AgentCheckCategory;
  title: string;
  status: AgentCheckStatus;
  countsTowardLevel: boolean;
  message: string;
  evidence: string | null;
  notes: string[];
  recommendation: string | null;
  specUrl: string;
}

export type AgentReadinessLevel = 0 | 1 | 2 | 3 | 4 | 5;

export type AiBotPurpose = 'search' | 'training' | 'user';

export interface AiBotPolicy {
  userAgent: string;
  purpose: AiBotPurpose;
  access: 'allowed' | 'blocked';
  source: 'specific' | 'wildcard' | 'default';
}

export interface ContentSignal {
  userAgent: string;
  directive: 'Content-Signal' | 'Content-Usage';
  preferences: Record<string, string>;
}

export interface AgentReadinessInfo {
  origin: string;
  level: AgentReadinessLevel;
  levelName: string;
  checks: AgentCheck[];
  summary: Record<AgentCheckStatus, number>;
  nextLevel: {
    level: AgentReadinessLevel;
    name: string;
    instruction: string;
    requirements: string[];
  } | null;
  isCommerce: boolean;
  commerceSignals: string[];
  aiBots: AiBotPolicy[];
  contentSignals: ContentSignal[];
}

export type PostQuantumStatus = 'safe' | 'partial' | 'vulnerable' | 'unknown';

export type PostQuantumComponent =
  'key-exchange' | 'certificate' | 'protocol' | 'symmetric' | 'dnssec';

export interface PostQuantumNotice {
  id: string;
  component: PostQuantumComponent;
  severity: Severity;
  title: string;
  detail: string;
  migration: string[];
}

export interface PostQuantumAssessment {
  status: PostQuantumStatus;
  summary: string;
  keyExchange: {
    status: 'post-quantum' | 'classical' | 'unknown';
    supportedGroups: string[];
    classicalGroup: string | null;
    reason: string | null;
  };
  authentication: {
    status: 'post-quantum' | 'classical' | 'unknown';
    algorithms: string[];
  };
  symmetric: {
    status: 'adequate' | 'reduced-margin' | 'unknown';
    cipher: string | null;
    keyBits: number | null;
  };
  notices: PostQuantumNotice[];
  migrationGuideUrl: string;
}

export type FindingCategory =
  'tls' | 'certificate' | 'post-quantum' | 'http' | 'dns' | 'email' | 'registration';

export interface Finding {
  id: string;
  category: FindingCategory;
  severity: Severity;
  title: string;
  detail: string;
  recommendation: string;
}

export type Grade = 'A' | 'B' | 'C' | 'D' | 'F';

export interface Score {
  value: number;
  grade: Grade;
}

export interface SectionError {
  section: Section;
  code: string;
  message: string;
}

export interface DomainInfo {
  domain: DomainName;
  fetchedAt: string;
  durationMs: number;
  tls: TlsInfo | null;
  http: HttpInfo | null;
  dns: DnsInfo | null;
  email: EmailInfo | null;
  registration: RegistrationInfo | null;
  postQuantum: PostQuantumAssessment | null;
  agent: AgentReadinessInfo | null;
  findings: Finding[];
  score: Score;
  errors: SectionError[];
}

export interface BatchProgress {
  completed: number;
  total: number;
  domain: string;
  result: BatchResult;
}

export interface BatchOptions extends FetchOptions {
  concurrency?: number;
  onProgress?: (progress: BatchProgress) => void;
}

export type BatchResult =
  | { domain: string; ok: true; info: DomainInfo }
  | { domain: string; ok: false; error: { code: string; message: string } };

export interface BatchSummary {
  total: number;
  succeeded: number;
  failed: number;
  durationMs: number;
  findingsBySeverity: Record<Severity, number>;
  averageScore: number | null;
}

export interface BatchReport {
  results: BatchResult[];
  summary: BatchSummary;
}
