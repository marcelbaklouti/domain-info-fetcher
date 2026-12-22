import { domainToASCII, domainToUnicode } from 'node:url';
import { parse as parsePublicSuffix } from 'tldts';
import { DomainInfoError } from './errors.js';
import type { DomainName } from './types.js';

const LABEL_PATTERN = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const MAXIMUM_DOMAIN_LENGTH = 253;

function extractHost(input: string): string {
  let host = input.trim();
  const schemeMatch = /^[a-z][a-z0-9+.-]*:\/\//i.exec(host);
  if (schemeMatch !== null) {
    host = host.slice(schemeMatch[0].length);
  }
  const pathStart = host.search(/[/?#]/);
  if (pathStart !== -1) {
    host = host.slice(0, pathStart);
  }
  const credentialsEnd = host.lastIndexOf('@');
  if (credentialsEnd !== -1) {
    host = host.slice(credentialsEnd + 1);
  }
  host = host.replace(/:\d+$/, '');
  host = host.replace(/\.$/, '');
  return host;
}

export function parseDomain(input: string): DomainName {
  if (typeof input !== 'string' || input.trim() === '') {
    throw new DomainInfoError('INVALID_DOMAIN', 'Domain name cannot be empty');
  }
  const host = extractHost(input);
  const ascii = domainToASCII(host).toLowerCase();
  if (ascii === '' || ascii.length > MAXIMUM_DOMAIN_LENGTH) {
    throw new DomainInfoError('INVALID_DOMAIN', `Invalid domain name: ${input}`);
  }
  const labels = ascii.split('.');
  const topLevelLabel = labels.at(-1) ?? '';
  const everyLabelValid = labels.every((label) => LABEL_PATTERN.test(label));
  if (labels.length < 2 || !everyLabelValid || /^\d+$/.test(topLevelLabel)) {
    throw new DomainInfoError('INVALID_DOMAIN', `Invalid domain name: ${input}`);
  }
  const suffixResult = parsePublicSuffix(ascii, { allowPrivateDomains: false });
  if (suffixResult.isIp === true || suffixResult.domain === null) {
    throw new DomainInfoError(
      'INVALID_DOMAIN',
      `Invalid domain name: ${input} is not a registrable domain`
    );
  }
  return {
    input,
    ascii,
    unicode: domainToUnicode(ascii),
    registrableDomain: suffixResult.domain,
    subdomain:
      suffixResult.subdomain === null || suffixResult.subdomain === ''
        ? null
        : suffixResult.subdomain,
    publicSuffix: suffixResult.publicSuffix ?? topLevelLabel,
    isIcann: suffixResult.isIcann === true,
  };
}

export function isValidDomain(input: string): boolean {
  try {
    parseDomain(input);
    return true;
  } catch {
    return false;
  }
}

export function formatDomain(domain: string): string {
  return domain
    .trim()
    .replace(/^(https?:\/\/)?(www\.)?/i, '')
    .replace(/\/$/, '')
    .toLowerCase();
}

export function extractSubdomain(domain: string): string | null {
  return parseDomain(domain).subdomain;
}

export function getRootDomain(domain: string): string {
  return parseDomain(domain).registrableDomain;
}

export function checkDomain(domain: string): boolean {
  return isValidDomain(domain);
}

export function dateToTimestamp(dateString: string): number {
  return new Date(dateString).getTime();
}
