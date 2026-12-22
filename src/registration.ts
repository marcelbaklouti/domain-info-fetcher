import { TtlCache } from './cache.js';
import { daysBetween } from './certificate.js';
import { DomainInfoError } from './errors.js';
import type { ResolvedOptions } from './options.js';
import { clearRdapBootstrapCache, fetchRdapRegistration } from './rdap.js';
import type { DomainName, RegistrationInfo } from './types.js';
import { clearWhoisServerCache, fetchWhoisRegistration } from './whois.js';

const registrationCache = new TtlCache<RegistrationInfo>(1000);

function buildCacheKey(domain: DomainName, options: ResolvedOptions): string {
  return [
    domain.registrableDomain,
    options.registrationSource,
    options.rdapBaseUrl ?? '',
    options.whoisServer ?? '',
    options.includeRaw ? 'raw' : 'plain',
  ].join('|');
}

async function fetchFromSource(
  domain: DomainName,
  options: ResolvedOptions
): Promise<RegistrationInfo> {
  if (options.registrationSource === 'rdap') {
    return fetchRdapRegistration(domain, options);
  }
  if (options.registrationSource === 'whois') {
    return fetchWhoisRegistration(domain, options);
  }
  try {
    return await fetchRdapRegistration(domain, options);
  } catch (rdapError) {
    if (
      rdapError instanceof DomainInfoError &&
      (rdapError.code === 'ABORTED' || rdapError.code === 'NOT_FOUND')
    ) {
      throw rdapError;
    }
    try {
      return await fetchWhoisRegistration(domain, options);
    } catch (whoisError) {
      if (whoisError instanceof DomainInfoError && whoisError.code === 'ABORTED') {
        throw whoisError;
      }
      const rdapMessage = rdapError instanceof Error ? rdapError.message : String(rdapError);
      const whoisMessage = whoisError instanceof Error ? whoisError.message : String(whoisError);
      throw new DomainInfoError(
        whoisError instanceof DomainInfoError ? whoisError.code : 'UNKNOWN',
        `${rdapMessage}; ${whoisMessage}`,
        { cause: whoisError }
      );
    }
  }
}

export async function inspectRegistration(
  domain: DomainName,
  options: ResolvedOptions
): Promise<RegistrationInfo> {
  const cacheKey = buildCacheKey(domain, options);
  if (options.cache) {
    const cached = registrationCache.get(cacheKey);
    if (cached !== undefined) {
      return {
        ...structuredClone(cached),
        daysUntilExpiry:
          cached.expiresAt === null ? null : daysBetween(options.now, new Date(cached.expiresAt)),
      };
    }
  }
  const registration = await fetchFromSource(domain, options);
  if (options.cache && options.cacheTtl > 0) {
    registrationCache.set(cacheKey, structuredClone(registration), options.cacheTtl);
  }
  return registration;
}

export function clearCache(): void {
  registrationCache.clear();
  clearRdapBootstrapCache();
  clearWhoisServerCache();
}
