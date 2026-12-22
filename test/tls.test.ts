import { afterEach, describe, expect, it } from 'vitest';
import {
  checkCertificate,
  checkPostQuantum,
  DomainInfoError,
  fetchDomainInfo,
  listRuntimePostQuantumGroups,
  type FetchOptions,
} from '../src/index.js';
import type * as tls from 'node:tls';
import { fixtures } from './helpers/fixtures.js';
import { startHttpsServer, type RunningServer } from './helpers/servers.js';

const runtimeSupportsPostQuantum = listRuntimePostQuantumGroups().length > 0;

describe('TLS inspection', () => {
  let server: RunningServer | undefined;

  async function start(tlsOptions: tls.TlsOptions = {}): Promise<FetchOptions> {
    server = await startHttpsServer(
      { key: fixtures.leafKey, cert: fixtures.leafChain, ...tlsOptions },
      (_request, response) => {
        response.end('ok');
      }
    );
    return {
      sections: ['tls'],
      resolveTo: '127.0.0.1',
      ports: { https: server.port },
      timeout: 4000,
      retries: 0,
    };
  }

  afterEach(async () => {
    await server?.close();
    server = undefined;
  });

  it('reads protocol, cipher and the full certificate chain', async () => {
    const options = await start();
    const { tls: tlsInfo, errors } = await fetchDomainInfo('example.test', {
      ...options,
      ca: fixtures.rootCertificate,
    });
    expect(errors).toEqual([]);
    expect(tlsInfo).not.toBeNull();
    expect(tlsInfo?.protocol).toBe('TLSv1.3');
    expect(tlsInfo?.cipher.symmetricKeyBits).toBeGreaterThanOrEqual(128);
    expect(tlsInfo?.trusted).toBe(true);
    expect(tlsInfo?.trustError).toBeNull();
    expect(tlsInfo?.hostnameMatches).toBe(true);
    expect(tlsInfo?.chain.map((certificate) => certificate.commonName)).toEqual([
      'example.test',
      'Fixture Issuing CA',
      'Fixture Root CA',
    ]);
    expect(tlsInfo?.certificate.pem).toBeUndefined();
    expect(tlsInfo?.remoteAddress).toBe('127.0.0.1');
  });

  it('reports an untrusted chain without failing', async () => {
    const options = await start();
    const info = await fetchDomainInfo('example.test', options);
    expect(info.tls?.trusted).toBe(false);
    expect(info.tls?.trustError).toBeTruthy();
    expect(info.findings.map((finding) => finding.id)).toContain('certificate.untrusted');
  });

  it('detects host name mismatches', async () => {
    const options = await start();
    const info = await fetchDomainInfo('other.test', { ...options, ca: fixtures.rootCertificate });
    expect(info.tls?.hostnameMatches).toBe(false);
    expect(info.tls?.trusted).toBe(false);
    const identifiers = info.findings.map((finding) => finding.id);
    expect(identifiers).toContain('certificate.hostname-mismatch');
    expect(identifiers).not.toContain('certificate.untrusted');
  });

  it('probes which protocol versions the server accepts', async () => {
    const options = await start({ minVersion: 'TLSv1.2' });
    const info = await fetchDomainInfo('example.test', options);
    expect(info.tls?.supportedProtocols).toEqual({
      TLSv1: false,
      'TLSv1.1': false,
      'TLSv1.2': true,
      'TLSv1.3': true,
    });
    expect(info.findings.map((finding) => finding.id)).not.toContain('tls.legacy-protocol');
  });

  it('flags deprecated protocol versions', async () => {
    const options = await start({ minVersion: 'TLSv1', ciphers: 'DEFAULT:@SECLEVEL=0' });
    const info = await fetchDomainInfo('example.test', options);
    expect(info.tls?.supportedProtocols?.TLSv1).toBe(true);
    expect(info.tls?.supportedProtocols?.['TLSv1.1']).toBe(true);
    const finding = info.findings.find((candidate) => candidate.id === 'tls.legacy-protocol');
    expect(finding?.severity).toBe('medium');
  });

  it('handles servers without TLS 1.3', async () => {
    const options = await start({ maxVersion: 'TLSv1.2' });
    const info = await fetchDomainInfo('example.test', options);
    expect(info.tls?.protocol).toBe('TLSv1.2');
    expect(info.tls?.supportedProtocols?.['TLSv1.3']).toBe(false);
    expect(info.postQuantum?.status).toBe('vulnerable');
    const identifiers = info.findings.map((finding) => finding.id);
    expect(identifiers).toContain('tls.no-tls13');
    expect(identifiers).toContain('pq.tls13-required');
    expect(identifiers).toContain('pq.key-exchange-classical');
  });

  it('skips probes when they are disabled', async () => {
    const options = await start();
    const info = await fetchDomainInfo('example.test', {
      ...options,
      probeProtocols: false,
      probePostQuantum: false,
    });
    expect(info.tls?.supportedProtocols).toBeNull();
    expect(info.tls?.postQuantumProbe.tested).toBe(false);
    expect(info.postQuantum?.status).toBe('unknown');
    expect(info.findings.map((finding) => finding.id)).toContain('pq.key-exchange-untested');
  });

  it.runIf(runtimeSupportsPostQuantum)('detects classical-only key exchange', async () => {
    const options = await start({ ecdhCurve: 'X25519:prime256v1' });
    const info = await fetchDomainInfo('example.test', options);
    expect(info.tls?.postQuantumProbe).toEqual({ tested: true, supportedGroups: [], reason: null });
    expect(info.tls?.keyExchange).toMatchObject({ type: 'ECDH', name: 'X25519' });
    expect(info.postQuantum?.status).toBe('vulnerable');
    expect(info.postQuantum?.keyExchange.classicalGroup).toBe('X25519');
    const notice = info.postQuantum?.notices.find(
      (candidate) => candidate.id === 'pq.key-exchange-classical'
    );
    expect(notice?.severity).toBe('medium');
    expect(notice?.migration.length).toBeGreaterThan(1);
    expect(info.postQuantum?.migrationGuideUrl).toContain('post-quantum-migration.md');
  });

  it.runIf(runtimeSupportsPostQuantum)('detects hybrid post-quantum key exchange', async () => {
    const options = await start({ ecdhCurve: 'X25519MLKEM768:X25519' });
    const assessment = await checkPostQuantum('example.test', options);
    expect(assessment.status).toBe('partial');
    expect(assessment.keyExchange.status).toBe('post-quantum');
    expect(assessment.keyExchange.supportedGroups).toEqual(['X25519MLKEM768']);
    expect(assessment.authentication.status).toBe('classical');
    expect(assessment.notices.map((notice) => notice.id)).toEqual(['pq.certificate-classical']);
  });

  it.runIf(listRuntimePostQuantumGroups().includes('SecP256r1MLKEM768'))(
    'finds less common post-quantum groups',
    async () => {
      const options = await start({ ecdhCurve: 'SecP256r1MLKEM768:prime256v1' });
      const assessment = await checkPostQuantum('example.test', options);
      expect(assessment.keyExchange.supportedGroups).toEqual(['SecP256r1MLKEM768']);
    }
  );

  it('audits weak keys and signatures', async () => {
    const options = await start({
      key: fixtures.weakKey,
      cert: fixtures.weakCertificate,
      ciphers: 'DEFAULT:@SECLEVEL=0',
    });
    const info = await fetchDomainInfo('weak.example.test', options);
    const identifiers = info.findings.map((finding) => finding.id);
    expect(identifiers).toContain('certificate.weak-key');
    expect(identifiers).toContain('certificate.weak-signature');
    expect(info.score.grade).not.toBe('A');
  });

  it('treats certificates as expired relative to the "now" option', async () => {
    const options = await start();
    const info = await fetchDomainInfo('example.test', {
      ...options,
      now: new Date('2200-01-01T00:00:00Z'),
    });
    expect(info.tls?.certificate.expired).toBe(true);
    const finding = info.findings.find((candidate) => candidate.id === 'certificate.expired');
    expect(finding?.severity).toBe('critical');
    expect(info.score.value).toBeLessThanOrEqual(60);
  });

  it('checkCertificate returns TLS data and can include the PEM', async () => {
    const options = await start();
    const tlsInfo = await checkCertificate('example.test', { ...options, includeRaw: true });
    expect(tlsInfo.certificate.pem).toContain('BEGIN CERTIFICATE');
    expect(tlsInfo.supportedProtocols).toBeNull();
  });

  it('records a section error when nothing listens', async () => {
    const options = await start();
    await server?.close();
    const info = await fetchDomainInfo('example.test', options);
    expect(info.tls).toBeNull();
    expect(info.postQuantum).toBeNull();
    expect(info.errors).toHaveLength(1);
    expect(info.errors[0]).toMatchObject({ section: 'tls', code: 'CONNECTION_FAILED' });
    expect(info.findings.map((finding) => finding.id)).toEqual(['tls.unavailable']);
    await expect(checkCertificate('example.test', options)).rejects.toMatchObject({
      name: 'DomainInfoError',
      code: 'CONNECTION_FAILED',
    });
  });

  it('times out when the server never answers the handshake', async () => {
    const net = await import('node:net');
    const silentServer = net.createServer(() => undefined);
    await new Promise<void>((resolve) => silentServer.listen(0, '127.0.0.1', resolve));
    const { port } = silentServer.address() as import('node:net').AddressInfo;
    try {
      const info = await fetchDomainInfo('example.test', {
        sections: ['tls'],
        resolveTo: '127.0.0.1',
        ports: { https: port },
        timeout: 200,
        retries: 0,
      });
      expect(info.errors[0]).toMatchObject({ section: 'tls', code: 'TIMEOUT' });
    } finally {
      silentServer.close();
    }
  });

  it('rejects when the signal is aborted', async () => {
    const options = await start();
    const controller = new AbortController();
    controller.abort();
    await expect(
      fetchDomainInfo('example.test', { ...options, signal: controller.signal })
    ).rejects.toBeInstanceOf(DomainInfoError);
  });
});
