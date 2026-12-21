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

function readKeyExchange(socket: tls.TLSSocket): KeyExchangeInfo | null {
  const ephemeralKeyInfo = socket.getEphemeralKeyInfo();
  if (ephemeralKeyInfo === null || !('type' in ephemeralKeyInfo)) {
    return null;
  }
  const { type, name, size } = ephemeralKeyInfo as { type?: string; name?: string; size?: number };
  if (type === undefined) {
    return null;
  }
  return { type, name: name ?? null, size: size ?? null };
}

function isHandshakeRejection(error: unknown): boolean {
  const code = readErrorCode(error);
  return (
    code !== null && (code.startsWith('ERR_SSL') || code === 'EPROTO' || code === 'ECONNRESET')
  );
}

async function probeProtocol(
  host: string,
  options: ResolvedOptions,
  version: TlsProtocolVersion
): Promise<boolean | null> {
  const legacy = version === 'TLSv1' || version === 'TLSv1.1';
  try {
    const socket = await openTlsSocket({
      host,
      options,
      overrides: {
        minVersion: version,
        maxVersion: version,
        ...(legacy ? { ciphers: LEGACY_PROTOCOL_CIPHERS } : {}),
      },
    });
    socket.destroy();
    return true;
  } catch (error) {
    return isHandshakeRejection(error) ? false : null;
  }
}

async function probeProtocols(
  host: string,
  options: ResolvedOptions
): Promise<Record<TlsProtocolVersion, boolean | null>> {
  const outcomes = await Promise.all(
    TLS_PROTOCOL_VERSIONS.map((version) => probeProtocol(host, options, version))
  );
  return {
    TLSv1: outcomes[0] ?? null,
    'TLSv1.1': outcomes[1] ?? null,
    'TLSv1.2': outcomes[2] ?? null,
    'TLSv1.3': outcomes[3] ?? null,
  };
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

async function probeKeyExchangeGroups(
  host: string,
  options: ResolvedOptions,
  groups: readonly string[]
): Promise<boolean | null> {
  try {
    const socket = await openTlsSocket({
      host,
      options,
      overrides: { minVersion: 'TLSv1.3', ecdhCurve: groups.join(':') },
    });
    socket.destroy();
    return true;
  } catch (error) {
    return isHandshakeRejection(error) ? false : null;
  }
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
  if (anyOtherOutcome !== true) {
    return { tested: true, supportedGroups: [], reason: null };
  }
  const individualOutcomes = await Promise.all(
    otherGroups.map((group) => probeKeyExchangeGroups(host, options, [group]))
  );
  return {
    tested: true,
    supportedGroups: otherGroups.filter((_group, index) => individualOutcomes[index] === true),
    reason: null,
  };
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
      options.probeProtocols ? probeProtocols(host, options) : Promise.resolve(null),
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
          ? { type: 'ML-KEM hybrid', name: postQuantumProbe.supportedGroups[0], size: null }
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
