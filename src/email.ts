import { createPublicKey } from 'node:crypto';
import { createDnsClient, lookupMx, lookupTxt, type DnsClient } from './dns.js';
import { DomainInfoError } from './errors.js';
import type { ResolvedOptions } from './options.js';
import type {
  DkimSelectorInfo,
  DmarcInfo,
  DomainName,
  EmailInfo,
  SpfInfo,
  SpfQualifier,
} from './types.js';

function parseTagList(record: string): Map<string, string> {
  const tags = new Map<string, string>();
  for (const part of record.split(';')) {
    const separatorIndex = part.indexOf('=');
    if (separatorIndex <= 0) {
      continue;
    }
    tags.set(
      part.slice(0, separatorIndex).trim().toLowerCase(),
      part.slice(separatorIndex + 1).trim()
    );
  }
  return tags;
}

export function parseSpf(txtRecords: readonly string[]): SpfInfo {
  const spfRecords = txtRecords.filter((record) => /^v=spf1(\s|$)/i.test(record.trim()));
  const record = spfRecords[0]?.trim() ?? null;
  const spfInfo: SpfInfo = {
    record,
    recordCount: spfRecords.length,
    allQualifier: null,
    includes: [],
    redirect: null,
  };
  if (record === null) {
    return spfInfo;
  }
  for (const term of record.split(/\s+/).slice(1)) {
    const lowerCaseTerm = term.toLowerCase();
    const allMatch = /^([+\-~?]?)all$/.exec(lowerCaseTerm);
    if (allMatch !== null) {
      spfInfo.allQualifier = (allMatch[1] === '' ? '+' : allMatch[1]) as SpfQualifier;
    } else if (/^[+\-~?]?include:/.test(lowerCaseTerm)) {
      spfInfo.includes.push(term.slice(term.indexOf(':') + 1));
    } else if (lowerCaseTerm.startsWith('redirect=')) {
      spfInfo.redirect = term.slice('redirect='.length);
    }
  }
  return spfInfo;
}

export function parseDmarc(txtRecords: readonly string[], foundAt: string): DmarcInfo | null {
  const record = txtRecords.find((candidate) => /^v=DMARC1\s*(;|$)/i.test(candidate.trim()));
  if (record === undefined) {
    return null;
  }
  const tags = parseTagList(record);
  const percentage = tags.get('pct');
  return {
    record: record.trim(),
    foundAt,
    policy: tags.get('p')?.toLowerCase() ?? null,
    subdomainPolicy: tags.get('sp')?.toLowerCase() ?? null,
    percentage: percentage !== undefined && /^\d+$/.test(percentage) ? Number(percentage) : null,
    aggregateReportUris: (tags.get('rua') ?? '')
      .split(',')
      .map((uri) => uri.trim())
      .filter((uri) => uri !== ''),
  };
}

export function parseDkim(
  selector: string,
  txtRecords: readonly string[]
): DkimSelectorInfo | null {
  const record = txtRecords.find(
    (candidate) => /(^|;)\s*p=/i.test(candidate) || /^v=DKIM1/i.test(candidate.trim())
  );
  if (record === undefined) {
    return null;
  }
  const tags = parseTagList(record);
  const publicKeyBase64 = (tags.get('p') ?? '').replace(/\s+/g, '');
  const keyType = tags.get('k')?.toLowerCase() ?? 'rsa';
  let keyBits: number | null = null;
  if (publicKeyBase64 !== '' && keyType === 'rsa') {
    try {
      const publicKey = createPublicKey({
        key: Buffer.from(publicKeyBase64, 'base64'),
        format: 'der',
        type: 'spki',
      });
      keyBits = publicKey.asymmetricKeyDetails?.modulusLength ?? null;
    } catch {
      keyBits = null;
    }
  } else if (publicKeyBase64 !== '' && keyType === 'ed25519') {
    keyBits = 256;
  }
  return { selector, keyType, keyBits, revoked: publicKeyBase64 === '' };
}

async function lookupDmarc(
  client: DnsClient,
  domain: DomainName,
  mailDomain: string
): Promise<DmarcInfo> {
  const candidateNames = [...new Set([mailDomain, domain.registrableDomain])];
  for (const candidateName of candidateNames) {
    const recordName = `_dmarc.${candidateName}`;
    const dmarc = parseDmarc(await lookupTxt(client, recordName), recordName);
    if (dmarc !== null) {
      return dmarc;
    }
  }
  return {
    record: null,
    foundAt: null,
    policy: null,
    subdomainPolicy: null,
    percentage: null,
    aggregateReportUris: [],
  };
}

async function lookupDkim(
  client: DnsClient,
  mailDomain: string,
  selectors: readonly string[]
): Promise<DkimSelectorInfo[]> {
  const results = await Promise.all(
    selectors.map(async (selector) =>
      parseDkim(selector, await lookupTxt(client, `${selector}._domainkey.${mailDomain}`))
    )
  );
  return results.filter((result): result is DkimSelectorInfo => result !== null);
}

export async function inspectEmail(
  domain: DomainName,
  options: ResolvedOptions
): Promise<EmailInfo> {
  const client = createDnsClient(options);
  try {
    const hostMx = await lookupMx(client, domain.ascii);
    const mailDomain =
      hostMx.length > 0 || domain.subdomain === null ? domain.ascii : domain.registrableDomain;
    const [mx, txt, dmarc, dkim, mtaStsRecords, tlsReportingRecords] = await Promise.all([
      mailDomain === domain.ascii ? Promise.resolve(hostMx) : lookupMx(client, mailDomain),
      lookupTxt(client, mailDomain),
      lookupDmarc(client, domain, mailDomain),
      lookupDkim(client, mailDomain, options.dkimSelectors),
      lookupTxt(client, `_mta-sts.${mailDomain}`),
      lookupTxt(client, `_smtp._tls.${mailDomain}`),
    ]);
    if (options.signal?.aborted === true) {
      throw new DomainInfoError('ABORTED', 'The operation was aborted');
    }
    if (client.lookupErrors.length >= client.attempts) {
      const firstError = client.lookupErrors[0];
      throw new DomainInfoError(
        firstError?.code === 'ETIMEOUT' ? 'TIMEOUT' : 'DNS_FAILED',
        `All email DNS lookups for ${mailDomain} failed (${firstError?.code ?? 'UNKNOWN'})`
      );
    }
    const mtaStsRecord = mtaStsRecords.find((record) => /^v=STSv1/i.test(record.trim())) ?? null;
    const tlsReportingRecord =
      tlsReportingRecords.find((record) => /^v=TLSRPTv1/i.test(record.trim())) ?? null;
    return {
      domain: mailDomain,
      mx,
      nullMx: mx.length === 1 && (mx[0]?.exchange === '' || mx[0]?.exchange === '.'),
      spf: parseSpf(txt),
      dmarc,
      dkim,
      mtaSts: {
        record: mtaStsRecord,
        id: mtaStsRecord === null ? null : (parseTagList(mtaStsRecord).get('id') ?? null),
      },
      tlsReporting: { record: tlsReportingRecord },
    };
  } finally {
    client.close();
  }
}
