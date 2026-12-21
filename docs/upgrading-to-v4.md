# Upgrading from 3.x to 4.0

Version 4 is a rewrite. Most projects need only the changes in the first two sections.

## 1. Requirements

| Topic         | 3.x               | 4.0                                   |
| ------------- | ----------------- | ------------------------------------- |
| Node.js       | 18.15 or newer    | 22.13 or newer                        |
| Module format | CommonJS          | ESM and CommonJS, both with types     |
| Dependencies  | chalk             | tldts (public suffix list)            |
| CLI binary    | `dist/bin/cli.js` | `dist/esm/cli.js` (same command name) |

`import` and `require` both keep working:

```js
import { fetchDomainInfo } from 'domain-info-fetcher';
const { fetchDomainInfo } = require('domain-info-fetcher');
```

## 2. Result fields were renamed

| 3.x                                    | 4.0                                                    |
| -------------------------------------- | ------------------------------------------------------ |
| `info.sslData`                         | `info.tls`                                             |
| `info.sslData.valid`                   | `info.tls.trusted` and `!info.tls.certificate.expired` |
| `info.sslData.validFrom` (timestamp)   | `info.tls.certificate.validFrom` (ISO string)          |
| `info.sslData.validTo` (timestamp)     | `info.tls.certificate.validTo` (ISO string)            |
| `info.sslData.details.subject`         | `info.tls.certificate.commonName`                      |
| `info.sslData.details.issuer`          | `info.tls.certificate.issuerName`                      |
| `info.sslData.certificate` (PEM)       | `info.tls.chain[0].pem`, needs `includeRaw: true`      |
| `info.sslData.intermediateCertificate` | `info.tls.chain[1].pem`, needs `includeRaw: true`      |
| `info.sslData.rootCertificate`         | `info.tls.chain.at(-1).pem`, needs `includeRaw: true`  |
| `info.serverData`                      | `info.http.server`                                     |
| `info.httpStatus`                      | `info.http.status`                                     |
| `info.dnsData.A`, `.MX`, `.NS`, ...    | `info.dns.a`, `.mx`, `.ns`, ... (lower case)           |
| `info.dnsData.SOA.nsname`              | `info.dns.soa.primaryNameServer`                       |
| `info.whoisData`                       | `info.registration` (RDAP first, WHOIS as fallback)    |
| `info.whoisData.creationDate` (Date)   | `info.registration.createdAt` (ISO string)             |
| `info.whoisData.expirationDate`        | `info.registration.expiresAt`, `.daysUntilExpiry`      |
| `info.whoisData.statusCodes`           | `info.registration.statuses`                           |
| `info.whoisData.rawText`               | `info.registration.raw`, needs `includeRaw: true`      |
| `info.whoisData.registrant.email`      | removed                                                |

All dates are ISO 8601 strings now, so the result survives `JSON.stringify` unchanged.

## 3. Behaviour changes

- **Partial failures no longer throw.** In 3.x a failed TLS, HTTP or DNS lookup rejected the whole
  call. In 4.0 every check that worked is returned, failed checks are `null` and listed in
  `info.errors`. Only invalid input and an aborted signal reject.

  ```js
  const info = await fetchDomainInfo('example.com');
  if (info.tls === null) {
    console.error(info.errors.find((error) => error.section === 'tls')?.message);
  }
  ```

- **Errors are typed.** Rejections are `DomainInfoError` instances with a `code` such as
  `INVALID_DOMAIN`, `INVALID_OPTION` or `ABORTED`.
- **The library is silent.** It never writes to the console. WHOIS referral messages are gone.
- **Invalid certificates are reported, not rejected.** Expired, self-signed and mismatching
  certificates are returned with `trusted: false` and a finding.
- **`www.` is kept.** `fetchDomainInfo('www.example.com')` checks `www.example.com`. Version 3
  silently checked `example.com`. The helper `formatDomain` still strips `www.`.
- **Subdomains use the public suffix list.** `getRootDomain('shop.example.co.uk')` returns
  `example.co.uk` (3.x returned `co.uk`).
- **DNS for subdomains.** `a`, `aaaa`, `cname`, `mx` and `txt` belong to the name you asked for.
  `ns`, `soa` and DNSSEC belong to the registrable domain. Mail records of the registrable domain
  are in `info.email`.
- **TXT records are joined.** A record split into several strings is returned as one string.
- **HTTP uses GET** instead of HEAD and follows redirects (the option existed in 3.x but was not
  applied).

## 4. Options

| 3.x                               | 4.0                                                              |
| --------------------------------- | ---------------------------------------------------------------- |
| `timeout`, `headers`              | unchanged                                                        |
| `followRedirects`, `maxRedirects` | unchanged, now applied                                           |
| `getWhoisData(domain, useCache)`  | `fetchDomainInfo(domain, { sections: ['registration'], cache })` |
| type `RequestOptions`             | type `FetchOptions`                                              |
| type `WhoisData`                  | type `RegistrationInfo`                                          |

## 5. CLI

Existing commands keep working: `--file`, `--concurrency`, `--format json|csv|table`, `--out`,
`--include`, `--exclude`, `--json`, `--timeout` and `--help`.

- `--include` and `--exclude` have the easier aliases `--only` and `--skip`. The old section names
  `ssl`, `server` and `whois` are still accepted.
- The CSV columns changed. See the header row of the output.
- JSON output follows the new result fields from section 2.
- Exit codes: `0` success, `1` a domain or one of its checks could not be completed, `2` a threshold was violated,
  `64` invalid command line.
- Progress and messages go to stderr, the report goes to stdout. Piping into `jq` works without
  extra flags.

## 6. New in 4.0

Post-quantum readiness, TLS version probing, certificate chain analysis, HTTP security headers,
AAAA, CAA, HTTPS records, DNSSEC, SPF, DMARC, DKIM, MTA-STS, RDAP, findings with a score,
`fetchMultipleDomainInfo`, retries, `AbortSignal`, custom DNS servers, `resolveTo`, Markdown,
NDJSON and SARIF reports, CI thresholds, and the
[agent readiness check](agent-readiness.md). See the [README](../README.md).
