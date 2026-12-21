import { DomainInfoError } from './errors.js';

export interface DerElement {
  tag: number;
  valueStart: number;
  valueEnd: number;
}

const SEQUENCE_TAG = 0x30;
const OBJECT_IDENTIFIER_TAG = 0x06;
const EXPLICIT_VERSION_TAG = 0xa0;

export function readDerElement(data: Uint8Array, offset: number): DerElement {
  const tag = data[offset];
  const firstLengthByte = data[offset + 1];
  if (tag === undefined || firstLengthByte === undefined) {
    throw new DomainInfoError('PROTOCOL_ERROR', 'Truncated DER structure');
  }
  let length = firstLengthByte;
  let valueStart = offset + 2;
  if ((firstLengthByte & 0x80) !== 0) {
    const lengthByteCount = firstLengthByte & 0x7f;
    if (lengthByteCount === 0 || lengthByteCount > 4) {
      throw new DomainInfoError('PROTOCOL_ERROR', 'Unsupported DER length encoding');
    }
    length = 0;
    for (let index = 0; index < lengthByteCount; index += 1) {
      const lengthByte = data[valueStart + index];
      if (lengthByte === undefined) {
        throw new DomainInfoError('PROTOCOL_ERROR', 'Truncated DER length');
      }
      length = length * 256 + lengthByte;
    }
    valueStart += lengthByteCount;
  }
  const valueEnd = valueStart + length;
  if (valueEnd > data.length) {
    throw new DomainInfoError('PROTOCOL_ERROR', 'DER element exceeds available data');
  }
  return { tag, valueStart, valueEnd };
}

export function readDerChildren(data: Uint8Array, parent: DerElement): DerElement[] {
  const children: DerElement[] = [];
  let offset = parent.valueStart;
  while (offset < parent.valueEnd) {
    const child = readDerElement(data, offset);
    children.push(child);
    offset = child.valueEnd;
  }
  return children;
}

export function decodeObjectIdentifier(data: Uint8Array, element: DerElement): string {
  const bytes = data.subarray(element.valueStart, element.valueEnd);
  const firstByte = bytes[0];
  if (firstByte === undefined) {
    throw new DomainInfoError('PROTOCOL_ERROR', 'Empty object identifier');
  }
  const firstArc = Math.min(Math.floor(firstByte / 40), 2);
  const components: number[] = [firstArc, firstByte - firstArc * 40];
  let current = 0;
  for (const byte of bytes.subarray(1)) {
    current = current * 128 + (byte & 0x7f);
    if ((byte & 0x80) === 0) {
      components.push(current);
      current = 0;
    }
  }
  return components.join('.');
}

function readAlgorithmIdentifier(
  data: Uint8Array,
  element: DerElement
): { oid: string; parameterOid: string | null } {
  const [algorithm, parameter] = readDerChildren(data, element);
  if (algorithm?.tag !== OBJECT_IDENTIFIER_TAG) {
    throw new DomainInfoError('PROTOCOL_ERROR', 'Malformed algorithm identifier');
  }
  return {
    oid: decodeObjectIdentifier(data, algorithm),
    parameterOid:
      parameter?.tag === OBJECT_IDENTIFIER_TAG ? decodeObjectIdentifier(data, parameter) : null,
  };
}

export interface CertificateAlgorithmIdentifiers {
  signatureOid: string;
  publicKeyOid: string;
  publicKeyParameterOid: string | null;
}

export function readCertificateAlgorithms(
  certificateDer: Uint8Array
): CertificateAlgorithmIdentifiers {
  const certificate = readDerElement(certificateDer, 0);
  const [toBeSigned, signatureAlgorithm] = readDerChildren(certificateDer, certificate);
  if (toBeSigned?.tag !== SEQUENCE_TAG || signatureAlgorithm?.tag !== SEQUENCE_TAG) {
    throw new DomainInfoError('PROTOCOL_ERROR', 'Malformed X.509 certificate');
  }
  const fields = readDerChildren(certificateDer, toBeSigned);
  const versionOffset = fields[0]?.tag === EXPLICIT_VERSION_TAG ? 1 : 0;
  const subjectPublicKeyInfo = fields[versionOffset + 5];
  if (subjectPublicKeyInfo?.tag !== SEQUENCE_TAG) {
    throw new DomainInfoError('PROTOCOL_ERROR', 'Malformed X.509 subject public key info');
  }
  const [publicKeyAlgorithm] = readDerChildren(certificateDer, subjectPublicKeyInfo);
  if (publicKeyAlgorithm?.tag !== SEQUENCE_TAG) {
    throw new DomainInfoError('PROTOCOL_ERROR', 'Malformed X.509 public key algorithm');
  }
  const publicKey = readAlgorithmIdentifier(certificateDer, publicKeyAlgorithm);
  return {
    signatureOid: readAlgorithmIdentifier(certificateDer, signatureAlgorithm).oid,
    publicKeyOid: publicKey.oid,
    publicKeyParameterOid: publicKey.parameterOid,
  };
}
