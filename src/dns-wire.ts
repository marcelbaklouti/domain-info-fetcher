import * as dgram from 'node:dgram';
import * as net from 'node:net';
import { randomInt } from 'node:crypto';
import { DomainInfoError } from './errors.js';

export const DNS_RECORD_TYPES = {
  TXT: 16,
  SVCB: 64,
  DS: 43,
  DNSKEY: 48,
  HTTPS: 65,
  OPT: 41,
} as const;

const DNS_CLASS_INTERNET = 1;
const EDNS_UDP_PAYLOAD_SIZE = 1232;
const EDNS_DNSSEC_OK_FLAG = 0x8000;
const TRUNCATED_FLAG = 0x0200;
const RESPONSE_FLAG = 0x8000;
const MAXIMUM_PORT = 65535;
const MAXIMUM_POINTER_JUMPS = 32;
const DEFAULT_DNS_PORT = 53;

export interface DnsWireRecord {
  name: string;
  type: number;
  timeToLive: number;
  data: Buffer;
}

export interface DnsWireResponse {
  responseCode: number;
  truncated: boolean;
  authenticatedData: boolean;
  answers: DnsWireRecord[];
}

export function encodeDnsName(name: string): Buffer {
  const labels = name
    .replace(/\.$/, '')
    .split('.')
    .filter((label) => label !== '');
  const parts: Buffer[] = [];
  for (const label of labels) {
    const encodedLabel = Buffer.from(label, 'ascii');
    if (encodedLabel.length > 63) {
      throw new DomainInfoError('INVALID_DOMAIN', `DNS label too long: ${label}`);
    }
    parts.push(Buffer.from([encodedLabel.length]), encodedLabel);
  }
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

export function encodeDnsQuery(identifier: number, name: string, recordType: number): Buffer {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(identifier, 0);
  header.writeUInt16BE(0x0100, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(1, 10);
  const question = Buffer.alloc(4);
  question.writeUInt16BE(recordType, 0);
  question.writeUInt16BE(DNS_CLASS_INTERNET, 2);
  const optRecord = Buffer.alloc(11);
  optRecord.writeUInt16BE(DNS_RECORD_TYPES.OPT, 1);
  optRecord.writeUInt16BE(EDNS_UDP_PAYLOAD_SIZE, 3);
  optRecord.writeUInt16BE(EDNS_DNSSEC_OK_FLAG, 7);
  return Buffer.concat([header, encodeDnsName(name), question, optRecord]);
}

export function readDnsName(message: Buffer, startOffset: number): { name: string; end: number } {
  const labels: string[] = [];
  let offset = startOffset;
  let end = -1;
  let jumps = 0;
  for (;;) {
    const length = message[offset];
    if (length === undefined) {
      throw new DomainInfoError('PROTOCOL_ERROR', 'Truncated DNS name');
    }
    if (length === 0) {
      offset += 1;
      break;
    }
    if ((length & 0xc0) === 0xc0) {
      const pointerLowByte = message[offset + 1];
      if (pointerLowByte === undefined || jumps >= MAXIMUM_POINTER_JUMPS) {
        throw new DomainInfoError('PROTOCOL_ERROR', 'Invalid DNS name compression');
      }
      if (end === -1) {
        end = offset + 2;
      }
      offset = ((length & 0x3f) << 8) | pointerLowByte;
      jumps += 1;
      continue;
    }
    if (offset + 1 + length > message.length) {
      throw new DomainInfoError('PROTOCOL_ERROR', 'Truncated DNS label');
    }
    labels.push(message.toString('ascii', offset + 1, offset + 1 + length));
    offset += 1 + length;
  }
  return { name: labels.join('.').toLowerCase(), end: end === -1 ? offset : end };
}

export function decodeDnsResponse(message: Buffer): DnsWireResponse {
  if (message.length < 12) {
    throw new DomainInfoError('PROTOCOL_ERROR', 'DNS response is too short');
  }
  const flags = message.readUInt16BE(2);
  const questionCount = message.readUInt16BE(4);
  const answerCount = message.readUInt16BE(6);
  const truncated = (flags & TRUNCATED_FLAG) !== 0;
  if (truncated) {
    return { responseCode: flags & 0x000f, truncated, authenticatedData: false, answers: [] };
  }
  let offset = 12;
  for (let index = 0; index < questionCount; index += 1) {
    offset = readDnsName(message, offset).end + 4;
  }
  const answers: DnsWireRecord[] = [];
  for (let index = 0; index < answerCount; index += 1) {
    const { name, end } = readDnsName(message, offset);
    if (end + 10 > message.length) {
      throw new DomainInfoError('PROTOCOL_ERROR', 'Truncated DNS resource record');
    }
    const type = message.readUInt16BE(end);
    const timeToLive = message.readUInt32BE(end + 4);
    const dataLength = message.readUInt16BE(end + 8);
    const dataStart = end + 10;
    if (dataStart + dataLength > message.length) {
      throw new DomainInfoError('PROTOCOL_ERROR', 'Truncated DNS record data');
    }
    answers.push({
      name,
      type,
      timeToLive,
      data: message.subarray(dataStart, dataStart + dataLength),
    });
    offset = dataStart + dataLength;
  }
  return {
    responseCode: flags & 0x000f,
    truncated,
    authenticatedData: (flags & 0x0020) !== 0,
    answers,
  };
}

export interface DnsServerAddress {
  address: string;
  port: number;
}

function requireValidPort(server: string, port: number): number {
  if (port < 1 || port > MAXIMUM_PORT) {
    throw new DomainInfoError('INVALID_OPTION', `Invalid DNS server port: ${server}`);
  }
  return port;
}

export function parseDnsServerAddress(server: string): DnsServerAddress {
  const bracketMatch = /^\[([^\]]+)\](?::(\d+))?$/.exec(server);
  if (bracketMatch?.[1] !== undefined) {
    return {
      address: bracketMatch[1],
      port:
        bracketMatch[2] === undefined
          ? DEFAULT_DNS_PORT
          : requireValidPort(server, Number(bracketMatch[2])),
    };
  }
  if (net.isIP(server) !== 0) {
    return { address: server, port: DEFAULT_DNS_PORT };
  }
  const portMatch = /^(.+):(\d+)$/.exec(server);
  if (portMatch?.[1] !== undefined && net.isIP(portMatch[1]) !== 0) {
    return { address: portMatch[1], port: requireValidPort(server, Number(portMatch[2])) };
  }
  throw new DomainInfoError('INVALID_OPTION', `Invalid DNS server address: ${server}`);
}

interface ExchangeOptions {
  timeout: number;
  signal: AbortSignal | undefined;
}

function isResponseToQuery(message: Buffer, query: Buffer): boolean {
  if (message.length < 12 || message.readUInt16BE(0) !== query.readUInt16BE(0)) {
    return false;
  }
  if ((message.readUInt16BE(2) & RESPONSE_FLAG) === 0 || message.readUInt16BE(4) !== 1) {
    return false;
  }
  try {
    const sentQuestion = readDnsName(query, 12);
    const receivedQuestion = readDnsName(message, 12);
    return (
      sentQuestion.name === receivedQuestion.name &&
      message.length >= receivedQuestion.end + 4 &&
      message.readUInt16BE(receivedQuestion.end) === query.readUInt16BE(sentQuestion.end)
    );
  } catch {
    return false;
  }
}

function exchangeOverUdp(
  server: DnsServerAddress,
  query: Buffer,
  options: ExchangeOptions
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    if (options.signal?.aborted === true) {
      reject(new DomainInfoError('ABORTED', 'The operation was aborted'));
      return;
    }
    const socket = dgram.createSocket(net.isIPv6(server.address) ? 'udp6' : 'udp4');
    let settled = false;
    const finish = (error: Error | null, response?: Buffer): void => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      options.signal?.removeEventListener('abort', onAbort);
      socket.close();
      if (error !== null) {
        reject(error);
      } else if (response !== undefined) {
        resolve(response);
      }
    };
    const onAbort = (): void => {
      finish(new DomainInfoError('ABORTED', 'The operation was aborted'));
    };
    const timer = setTimeout(() => {
      finish(new DomainInfoError('TIMEOUT', `DNS query to ${server.address} timed out`));
    }, options.timeout);
    options.signal?.addEventListener('abort', onAbort, { once: true });
    socket.once('error', (error) => {
      finish(error);
    });
    socket.on('message', (message) => {
      if (isResponseToQuery(message, query)) {
        finish(null, message);
      }
    });
    socket.connect(server.port, server.address, () => {
      if (settled) {
        return;
      }
      socket.send(query, (error) => {
        if (error !== null) {
          finish(error);
        }
      });
    });
  });
}

function exchangeOverTcp(
  server: DnsServerAddress,
  query: Buffer,
  options: ExchangeOptions
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    if (options.signal?.aborted === true) {
      reject(new DomainInfoError('ABORTED', 'The operation was aborted'));
      return;
    }
    const socket = net.connect({ host: server.address, port: server.port });
    const chunks: Buffer[] = [];
    const onAbort = (): void => {
      socket.destroy(new DomainInfoError('ABORTED', 'The operation was aborted'));
    };
    const cleanUp = (): void => {
      options.signal?.removeEventListener('abort', onAbort);
    };
    options.signal?.addEventListener('abort', onAbort, { once: true });
    socket.setTimeout(options.timeout, () => {
      socket.destroy(new DomainInfoError('TIMEOUT', `DNS query to ${server.address} timed out`));
    });
    socket.once('connect', () => {
      const lengthPrefix = Buffer.alloc(2);
      lengthPrefix.writeUInt16BE(query.length, 0);
      socket.write(Buffer.concat([lengthPrefix, query]));
    });
    socket.on('data', (chunk: Buffer) => {
      chunks.push(chunk);
      const received = Buffer.concat(chunks);
      if (received.length >= 2 && received.length >= 2 + received.readUInt16BE(0)) {
        cleanUp();
        socket.destroy();
        resolve(received.subarray(2, 2 + received.readUInt16BE(0)));
      }
    });
    socket.once('error', (error) => {
      cleanUp();
      reject(error);
    });
    socket.once('close', () => {
      cleanUp();
      reject(new DomainInfoError('PROTOCOL_ERROR', 'DNS server closed the connection early'));
    });
  });
}

export async function queryDnsRecords(
  servers: readonly string[],
  name: string,
  recordType: number,
  options: ExchangeOptions
): Promise<DnsWireResponse> {
  if (servers.length === 0) {
    throw new DomainInfoError('DNS_FAILED', 'No DNS servers are configured');
  }
  let lastError: unknown = new DomainInfoError('DNS_FAILED', 'DNS query failed');
  for (const serverText of servers) {
    const server = parseDnsServerAddress(serverText);
    const query = encodeDnsQuery(randomInt(0, 65536), name, recordType);
    try {
      const udpResponse = decodeDnsResponse(await exchangeOverUdp(server, query, options));
      if (!udpResponse.truncated) {
        return udpResponse;
      }
      return decodeDnsResponse(await exchangeOverTcp(server, query, options));
    } catch (error) {
      if (error instanceof DomainInfoError && error.code === 'ABORTED') {
        throw error;
      }
      lastError = error;
    }
  }
  throw lastError;
}

export function onlyRecordsOfType(response: DnsWireResponse, recordType: number): DnsWireRecord[] {
  return response.answers.filter((record) => record.type === recordType);
}
