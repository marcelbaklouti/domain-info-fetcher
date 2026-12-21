import * as dgram from 'node:dgram';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import type { AddressInfo } from 'node:net';
import type * as tls from 'node:tls';
import { encodeDnsName, readDnsName } from '../../src/dns-wire.js';

export interface RunningServer {
  port: number;
  close: () => Promise<void>;
}

function closeServer(server: { close: (callback: () => void) => void }): Promise<void> {
  return new Promise((resolve) => {
    server.close(() => {
      resolve();
    });
  });
}

export async function startHttpsServer(
  tlsOptions: tls.TlsOptions,
  handler: http.RequestListener
): Promise<RunningServer> {
  const server = https.createServer(tlsOptions, handler);
  server.on('tlsClientError', () => undefined);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    port: (server.address() as AddressInfo).port,
    close: () => {
      server.closeAllConnections();
      return closeServer(server);
    },
  };
}

export async function startHttpServer(handler: http.RequestListener): Promise<RunningServer> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    port: (server.address() as AddressInfo).port,
    close: () => {
      server.closeAllConnections();
      return closeServer(server);
    },
  };
}

export async function startWhoisServer(
  respond: (query: string) => string
): Promise<RunningServer & { queries: string[] }> {
  const queries: string[] = [];
  const server = net.createServer((socket) => {
    let received = '';
    socket.on('data', (chunk: Buffer) => {
      received += chunk.toString('utf8');
      if (received.includes('\n')) {
        const query = received.trim();
        queries.push(query);
        socket.end(respond(query));
      }
    });
    socket.on('error', () => undefined);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    port: (server.address() as AddressInfo).port,
    queries,
    close: () => closeServer(server),
  };
}

export type DnsFixtureRecord =
  | { type: 'A'; address: string }
  | { type: 'AAAA'; address: string }
  | { type: 'CNAME'; target: string }
  | { type: 'NS'; target: string }
  | { type: 'MX'; priority: number; exchange: string }
  | { type: 'TXT'; chunks: string[] }
  | { type: 'SOA'; primary: string; hostmaster: string; serial: number }
  | { type: 'CAA'; flags: number; tag: string; value: string }
  | { type: 'DS'; keyTag: number; algorithm: number; digestType: number; digest: string }
  | { type: 'DNSKEY'; flags: number; algorithm: number; publicKey: string }
  | { type: 'HTTPS'; priority: number; target: string; alpn: string[]; ech?: boolean }
  | { type: 'SVCB'; priority: number; target: string; alpn: string[]; ech?: boolean };

const RECORD_TYPE_CODES: Record<DnsFixtureRecord['type'], number> = {
  A: 1,
  NS: 2,
  CNAME: 5,
  SOA: 6,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  DS: 43,
  DNSKEY: 48,
  SVCB: 64,
  HTTPS: 65,
  CAA: 257,
};

function uint16(value: number): Buffer {
  const buffer = Buffer.alloc(2);
  buffer.writeUInt16BE(value, 0);
  return buffer;
}

function uint32(value: number): Buffer {
  const buffer = Buffer.alloc(4);
  buffer.writeUInt32BE(value, 0);
  return buffer;
}

function encodeIpv6(address: string): Buffer {
  const [head = '', tail = ''] = address.split('::');
  const headGroups = head === '' ? [] : head.split(':');
  const tailGroups = tail === '' ? [] : tail.split(':');
  const missingGroups = address.includes('::') ? 8 - headGroups.length - tailGroups.length : 0;
  const groups = [...headGroups, ...new Array<string>(missingGroups).fill('0'), ...tailGroups];
  return Buffer.concat(groups.map((group) => uint16(Number.parseInt(group, 16))));
}

function encodeRecordData(record: DnsFixtureRecord): Buffer {
  switch (record.type) {
    case 'A':
      return Buffer.from(record.address.split('.').map(Number));
    case 'AAAA':
      return encodeIpv6(record.address);
    case 'CNAME':
    case 'NS':
      return encodeDnsName(record.target);
    case 'MX':
      return Buffer.concat([uint16(record.priority), encodeDnsName(record.exchange)]);
    case 'TXT':
      return Buffer.concat(
        record.chunks.flatMap((chunk) => [
          Buffer.from([Buffer.byteLength(chunk)]),
          Buffer.from(chunk),
        ])
      );
    case 'SOA':
      return Buffer.concat([
        encodeDnsName(record.primary),
        encodeDnsName(record.hostmaster),
        uint32(record.serial),
        uint32(7200),
        uint32(3600),
        uint32(1209600),
        uint32(300),
      ]);
    case 'CAA':
      return Buffer.concat([
        Buffer.from([record.flags, record.tag.length]),
        Buffer.from(record.tag),
        Buffer.from(record.value),
      ]);
    case 'DS':
      return Buffer.concat([
        uint16(record.keyTag),
        Buffer.from([record.algorithm, record.digestType]),
        Buffer.from(record.digest, 'hex'),
      ]);
    case 'DNSKEY':
      return Buffer.concat([
        uint16(record.flags),
        Buffer.from([3, record.algorithm]),
        Buffer.from(record.publicKey, 'base64'),
      ]);
    case 'SVCB':
    case 'HTTPS': {
      const alpnValue = Buffer.concat(
        record.alpn.flatMap((identifier) => [
          Buffer.from([identifier.length]),
          Buffer.from(identifier),
        ])
      );
      const parameters = [uint16(1), uint16(alpnValue.length), alpnValue];
      if (record.ech === true) {
        parameters.push(uint16(5), uint16(4), Buffer.from([0, 1, 2, 3]));
      }
      return Buffer.concat([uint16(record.priority), encodeDnsName(record.target), ...parameters]);
    }
  }
}

export type DnsZone = Record<string, DnsFixtureRecord[]>;

export interface DnsServerOptions {
  refuseEverything?: boolean;
}

function buildDnsResponse(query: Buffer, zone: DnsZone, options: DnsServerOptions): Buffer {
  const question = readDnsName(query, 12);
  const questionType = query.readUInt16BE(question.end);
  const questionSection = query.subarray(12, question.end + 4);
  const records = zone[question.name];
  const answers = (records ?? []).filter(
    (record) => RECORD_TYPE_CODES[record.type] === questionType
  );
  const responseCode = options.refuseEverything === true ? 5 : records === undefined ? 3 : 0;
  const header = Buffer.alloc(12);
  header.writeUInt16BE(query.readUInt16BE(0), 0);
  header.writeUInt16BE(0x8180 | responseCode, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(responseCode === 0 ? answers.length : 0, 6);
  const answerSection =
    responseCode === 0
      ? answers.map((record) => {
          const data = encodeRecordData(record);
          return Buffer.concat([
            Buffer.from([0xc0, 0x0c]),
            uint16(RECORD_TYPE_CODES[record.type]),
            uint16(1),
            uint32(300),
            uint16(data.length),
            data,
          ]);
        })
      : [];
  return Buffer.concat([header, questionSection, ...answerSection]);
}

export async function startDnsServer(
  zone: DnsZone,
  options: DnsServerOptions = {}
): Promise<RunningServer & { address: string; queryCount: () => number }> {
  let queryCount = 0;
  const createTcpServer = (): net.Server =>
    net.createServer((socket) => {
      socket.on('data', (chunk: Buffer) => {
        queryCount += 1;
        const response = buildDnsResponse(chunk.subarray(2), zone, options);
        socket.end(Buffer.concat([uint16(response.length), response]));
      });
      socket.on('error', () => undefined);
    });
  const bindBothProtocols = async (): Promise<{
    udpSocket: dgram.Socket;
    tcpServer: net.Server;
    port: number;
  }> => {
    for (;;) {
      const candidateSocket = dgram.createSocket('udp4');
      await new Promise<void>((resolve) => candidateSocket.bind(0, '127.0.0.1', resolve));
      const candidatePort = candidateSocket.address().port;
      const candidateServer = createTcpServer();
      const listening = await new Promise<boolean>((resolve) => {
        candidateServer.once('error', () => {
          resolve(false);
        });
        candidateServer.listen(candidatePort, '127.0.0.1', () => {
          resolve(true);
        });
      });
      if (listening) {
        return { udpSocket: candidateSocket, tcpServer: candidateServer, port: candidatePort };
      }
      await new Promise<void>((resolve) =>
        candidateSocket.close(() => {
          resolve();
        })
      );
    }
  };
  const { udpSocket, tcpServer, port } = await bindBothProtocols();
  udpSocket.on('message', (query, remote) => {
    queryCount += 1;
    udpSocket.send(buildDnsResponse(query, zone, options), remote.port, remote.address);
  });
  return {
    port,
    address: `127.0.0.1:${port}`,
    queryCount: () => queryCount,
    close: async () => {
      await new Promise<void>((resolve) =>
        udpSocket.close(() => {
          resolve();
        })
      );
      await closeServer(tcpServer);
    },
  };
}
