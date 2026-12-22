import { setTimeout as delay } from 'node:timers/promises';
import * as tls from 'node:tls';
import { POST_QUANTUM_KEY_EXCHANGE_GROUPS, symmetricKeyBitsFromCipher } from './algorithms.js';
import { describeCertificate } from './certificate.js';
import { DomainInfoError, readErrorCode, toDomainInfoError } from './errors.js';
import type { ResolvedOptions } from './options.js';
import {
  TLS_PROTOCOL_VERSIONS,
  type CertificateInfo,
  type KeyExchangeInfo,
  type PostQuantumProbe,
  type TlsInfo,
  type TlsProtocolVersion,
} from './types.js';

const MAXIMUM_CHAIN_LENGTH = 10;
const LEGACY_PROTOCOL_CIPHERS = 'DEFAULT:@SECLEVEL=0';

interface HandshakeParameters {
  host: string;
  options: ResolvedOptions;
  overrides?: tls.ConnectionOptions;
}

function openTlsSocket(parameters: HandshakeParameters): Promise<tls.TLSSocket> {
  const { host, options, overrides } = parameters;
  return new Promise((resolve, reject) => {
    if (options.signal?.aborted === true) {
      reject(new DomainInfoError('ABORTED', 'The operation was aborted'));
      return;
    }
    const socket = tls.connect({
      host: options.resolveTo ?? host,
      port: options.httpsPort,
      servername: host,
      rejectUnauthorized: false,
      ALPNProtocols: ['h2', 'http/1.1'],
      ...(options.additionalCertificateAuthorities.length === 0
        ? {}
        : { ca: [...tls.rootCertificates, ...options.additionalCertificateAuthorities] }),
      ...overrides,
    });
    const onAbort = (): void => {
      socket.destroy(new DomainInfoError('ABORTED', 'The operation was aborted'));
    };
    const cleanUp = (): void => {
      options.signal?.removeEventListener('abort', onAbort);
      socket.setTimeout(0);
    };
    options.signal?.addEventListener('abort', onAbort, { once: true });
    socket.setTimeout(options.timeout, () => {
      socket.destroy(
        new DomainInfoError('TIMEOUT', `TLS handshake timed out after ${options.timeout} ms`)
      );
    });
    socket.once('secureConnect', () => {
      cleanUp();
      resolve(socket);
    });
    socket.once('error', (error: Error) => {
      cleanUp();
      reject(error);
    });
  });
}

function readChain(socket: tls.TLSSocket, now: Date, includePem: boolean): CertificateInfo[] {
  const chain: CertificateInfo[] = [];
  const seenFingerprints = new Set<string>();
  let current: tls.DetailedPeerCertificate | undefined = socket.getPeerCertificate(true);
  while (
    current?.raw !== undefined &&
    !seenFingerprints.has(current.fingerprint256) &&
    chain.length < MAXIMUM_CHAIN_LENGTH
  ) {
    seenFingerprints.add(current.fingerprint256);
    chain.push(describeCertificate(current.raw, now, includePem));
    current = current.issuerCertificate;
  }
  return chain;
}

export function describeKeyExchange(
  type: string,
  name: string | null,
  size: number | null
): KeyExchangeInfo {
  if (name === null || !/MLKEM/i.test(name)) {
    return { type, name, size };
  }
  return { type: /^MLKEM/i.test(name) ? 'ML-KEM' : 'ML-KEM hybrid', name, size };
}

function readKeyExchange(socket: tls.TLSSocket): KeyExchangeInfo | null {
  const ephemeralKeyInfo = socket.getEphemeralKeyInfo();
  if (ephemeralKeyInfo === null || !('type' in ephemeralKeyInfo)) {
    return null;
  }
  const { type, name, size } = ephemeralKeyInfo as { type?: string; name?: string; size?: number };
  if (type === undefined) {
    return null;
  }
  return describeKeyExchange(type, name ?? null, size ?? null);
}

type HandshakeOutcome = 'accepted' | 'rejected' | 'reset' | 'failed';

const RESET_RETRY_DELAY = 250;

async function attemptHandshake(
  host: string,
  options: ResolvedOptions,
  overrides: tls.ConnectionOptions
): Promise<HandshakeOutcome> {
  try {
    const socket = await openTlsSocket({ host, options, overrides });
    socket.destroy();
    return 'accepted';
  } catch (error) {
    if (options.signal?.aborted === true) {
      throw toDomainInfoError(error, 'The operation was aborted');
    }
    const code = readErrorCode(error);
    if (code === 'ECONNRESET') {
      return 'reset';
    }
    return code !== null && (code.startsWith('ERR_SSL') || code === 'EPROTO')
      ? 'rejected'
      : 'failed';
  }
}

async function probeHandshake(
  host: string,
  options: ResolvedOptions,
  overrides: tls.ConnectionOptions
): Promise<boolean | null> {
  const firstOutcome = await attemptHandshake(host, options, overrides);
  if (firstOutcome === 'accepted') {
    return true;
  }
  if (firstOutcome === 'rejected') {
    return false;
  }
  if (firstOutcome === 'failed') {
    return null;
  }
  await delay(RESET_RETRY_DELAY);
  const secondOutcome = await attemptHandshake(host, options, overrides);
  if (secondOutcome === 'accepted') {
    return true;
  }
  if (secondOutcome === 'rejected') {
    return false;
  }
  if (secondOutcome === 'failed') {
    return null;
  }
  const controlOutcome = await attemptHandshake(host, options, {});
  return controlOutcome === 'accepted' ? false : null;
}

async function probeProtocols(
  host: string,
  options: ResolvedOptions,
  negotiatedProtocol: string | null
): Promise<Record<TlsProtocolVersion, boolean | null>> {
  const outcomes: Record<TlsProtocolVersion, boolean | null> = {
    TLSv1: null,
    'TLSv1.1': null,
    'TLSv1.2': null,
    'TLSv1.3': null,
  };
  for (const version of TLS_PROTOCOL_VERSIONS) {
    if (version === negotiatedProtocol) {
      outcomes[version] = true;
      continue;
    }
    const legacy = version === 'TLSv1' || version === 'TLSv1.1';
    outcomes[version] = await probeHandshake(host, options, {
      minVersion: version,
      maxVersion: version,
      ...(legacy ? { ciphers: LEGACY_PROTOCOL_CIPHERS } : {}),
    });
  }
  return outcomes;
}

let cachedRuntimeGroups: string[] | undefined;

export function listRuntimePostQuantumGroups(): string[] {
  cachedRuntimeGroups ??= POST_QUANTUM_KEY_EXCHANGE_GROUPS.filter((group) => {
    try {
      tls.createSecureContext({ ecdhCurve: group });
      return true;
    } catch {
      return false;
    }
  });
  return [...cachedRuntimeGroups];
}

function probeKeyExchangeGroups(
  host: string,
  options: ResolvedOptions,
  groups: readonly string[]
): Promise<boolean | null> {
  return probeHandshake(host, options, { minVersion: 'TLSv1.3', ecdhCurve: groups.join(':') });
}

async function probePostQuantum(host: string, options: ResolvedOptions): Promise<PostQuantumProbe> {
  const runtimeGroups = listRuntimePostQuantumGroups();
  const [preferredGroup, ...otherGroups] = runtimeGroups;
  if (preferredGroup === undefined) {
    return {
      tested: false,
      supportedGroups: [],
      reason: `This Node.js runtime (OpenSSL ${process.versions.openssl}) has no ML-KEM support. Use Node.js 22.20 or newer with OpenSSL 3.5 to test post-quantum key exchange.`,
    };
  }
  const preferredOutcome = await probeKeyExchangeGroups(host, options, [preferredGroup]);
  if (preferredOutcome === true) {
    return { tested: true, supportedGroups: [preferredGroup], reason: null };
  }
  if (preferredOutcome === null) {
    return {
      tested: false,
      supportedGroups: [],
      reason: 'The post-quantum probe connection failed before the handshake completed.',
    };
  }
  if (otherGroups.length === 0) {
    return { tested: true, supportedGroups: [], reason: null };
  }
  const anyOtherOutcome = await probeKeyExchangeGroups(host, options, otherGroups);
  if (anyOtherOutcome === null) {
    return {
      tested: false,
      supportedGroups: [],
      reason: 'The post-quantum probe connection failed before the handshake completed.',
    };
  }
  if (!anyOtherOutcome) {
    return { tested: true, supportedGroups: [], reason: null };
  }
  const supportedGroups: string[] = [];
  for (const group of otherGroups) {
    if ((await probeKeyExchangeGroups(host, options, [group])) === true) {
      supportedGroups.push(group);
    }
  }
  return { tested: true, supportedGroups, reason: null };
}

export async function inspectTls(host: string, options: ResolvedOptions): Promise<TlsInfo> {
  const startedAt = performance.now();
  let socket: tls.TLSSocket;
  try {
    socket = await openTlsSocket({ host, options });
  } catch (error) {
    throw toDomainInfoError(error, `TLS connection to ${host}:${options.httpsPort} failed`);
  }
  const handshakeTimeMs = Math.round(performance.now() - startedAt);
  try {
    const chain = readChain(socket, options.now, options.includeRaw);
    const certificate = chain[0];
    if (certificate === undefined) {
      throw new DomainInfoError('PROTOCOL_ERROR', `${host} did not present a certificate`);
    }
    const cipher = socket.getCipher();
    const protocol = socket.getProtocol();
    const hostnameError = tls.checkServerIdentity(host, socket.getPeerCertificate());
    const tlsThirteenNegotiated = protocol === 'TLSv1.3';
    const [supportedProtocols, postQuantumProbe] = await Promise.all([
      options.probeProtocols ? probeProtocols(host, options, protocol) : Promise.resolve(null),
      !options.probePostQuantum
        ? Promise.resolve<PostQuantumProbe>({
            tested: false,
            supportedGroups: [],
            reason: 'The post-quantum probe was disabled.',
          })
        : !tlsThirteenNegotiated
          ? Promise.resolve<PostQuantumProbe>({ tested: true, supportedGroups: [], reason: null })
          : probePostQuantum(host, options),
    ]);
    return {
      host,
      port: options.httpsPort,
      remoteAddress: socket.remoteAddress ?? null,
      protocol,
      cipher: {
        name: cipher.name,
        standardName: cipher.standardName,
        symmetricKeyBits: symmetricKeyBitsFromCipher(cipher.standardName),
      },
      keyExchange:
        readKeyExchange(socket) ??
        (tlsThirteenNegotiated && postQuantumProbe.supportedGroups[0] !== undefined
          ? describeKeyExchange('ML-KEM', postQuantumProbe.supportedGroups[0], null)
          : null),
      alpnProtocol: typeof socket.alpnProtocol === 'string' ? socket.alpnProtocol : null,
      trusted: socket.authorized,
      trustError: socket.authorized ? null : String(socket.authorizationError),
      hostnameMatches: hostnameError === undefined,
      certificate,
      chain,
      supportedProtocols,
      postQuantumProbe,
      handshakeTimeMs,
    };
  } finally {
    socket.destroy();
  }
}
