# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [4.0.0] - 2026-12-21

Complete rewrite. See [docs/upgrading-to-v4.md](docs/upgrading-to-v4.md) for the upgrade steps.

### Added

- Security audit: every result contains `findings` with severity and recommendation, and a `score` from 0 to 100 with a grade from A to F
- Post-quantum assessment: `postQuantum` reports whether key exchange (ML-KEM hybrid groups) and certificates (ML-DSA, SLH-DSA) are quantum safe, with notices and migration steps
- [Post-quantum migration guide](docs/post-quantum-migration.md)
- Agent readiness check inspired by isitagentready.com: 25 checks in five groups (discoverability, content accessibility, bot access control, API, auth and MCP discovery, commerce), a level from 0 to 5 and the steps to the next level. See the [agent readiness guide](docs/agent-readiness.md)
- TLS details: negotiated protocol and cipher, supported TLS versions, certificate chain, trust and hostname validation, key and signature algorithms
- HTTP details: redirect chain, HTTP to HTTPS redirect check, security headers (HSTS, CSP and others)
- DNS: AAAA, CNAME, SOA, CAA, HTTPS records and DNSSEC (DS, DNSKEY), custom DNS servers
- Email security: SPF, DMARC, DKIM and MTA-STS
- Registration data through RDAP with WHOIS as fallback
- `checkCertificate`, `checkPostQuantum`, `checkAgentReadiness`, `formatReport`, `parseDomain`, `auditDomain`
- Batch API with `concurrency`, `onProgress` and a summary
- Options: `sections`, `retries`, `retryDelay`, `signal`, `dnsServers`, `resolveTo`, `ports`, `ca`, `probeProtocols`, `probePostQuantum`, `dkimSelectors`, `registrationSource`, `cache`, `cacheTtl`, `includeRaw`
- CLI thresholds for monitoring and CI: `--fail-on`, `--min-score`, `--cert-days`, `--domain-days`, `--min-agent-level` with exit code 2
- CLI report formats: `table`, `json`, `ndjson`, `csv`, `markdown`, `sarif`
- CLI options `--quick`, `--details`, `--raw`, `--quiet`, `--no-color`, `--dns-server`, `--resolve-to`, `--port`, `--http-port`, `--ca`, `--registration-source`, `--whois-server`, `--rdap-url`, `--dkim-selector`, stdin input with `--file -`
- ESM and CommonJS builds with type definitions for both
- Internationalized domain names and public suffix aware domain parsing
- Offline test suite against local TLS, HTTP, DNS, WHOIS and RDAP servers
- CI workflow for Node.js 22 and 24

### Changed

- **Breaking:** Node.js 22.13 or newer is required
- **Breaking:** the result shape is new (`tls`, `http`, `dns`, `email`, `registration`, `postQuantum`, `findings`, `score`, `errors`); all dates are ISO strings
- **Breaking:** `fetchDomainInfo` no longer throws when a single check fails; failed checks are listed in `errors`
- **Breaking:** `fetchMultipleDomainInfo` returns `{ results, summary }`
- **Breaking:** certificate PEMs and raw registration data are only included with `includeRaw: true`
- **Breaking:** `www.` is no longer removed from the input
- **Breaking:** CLI filters use the sections `tls`, `http`, `dns`, `email`, `registration`, `agent`
- CLI exit codes: 0 success, 1 a domain or one of its checks could not be completed, 2 threshold violated, 64 usage error
- Checks that could not run are reported as findings; a domain that does not exist in DNS is a critical finding
- Certificate expiry warnings scale with the certificate lifetime
- Cookies sent by the server are never part of the result

### Dependencies

- Removed `chalk`; colors use the built-in `node:util` `styleText`
- Added `tldts` for the public suffix list (the only runtime dependency)
- Jest replaced by Vitest 5
- ESLint 8 replaced by ESLint 10 with flat config and typescript-eslint 8
- TypeScript 5 replaced by TypeScript 6.0 (TypeScript 7 is not yet supported by typescript-eslint)
- Prettier 3.10

## [3.0.0] - 2025-09-06

### Added

- CLI batch processing: `--file <path>` to read domains, `--concurrency <n>` for parallelism
- Export formats: `--format json|csv|table` and `--out <file>` for writing results
- Include/Exclude filters: `--include ssl,server,dns,http,whois` and `--exclude ...`
- Enhanced diagnostics: per-domain progress indicators and aggregated error summary

### Changed

- Refactored CLI to support single and batch modes with consistent output
- Improved table rendering and JSON structure for batch runs

### Internal

- Extracted domain utilities to `src/utils.ts`; removed circular imports
- Type-only `WhoisData` import/exports to avoid runtime cycles

## [2.3.0] - 2025-03-03

### Added

- WHOIS data integration with new `whoisData` property in the `DomainInfo` object
- Built-in WHOIS protocol implementation using native Node.js modules
- TLD-specific WHOIS server mapping for accurate results
- Data extraction for registration dates, expiration dates, registrar information
- Domain status codes and registrant information (when available)
- Caching system for WHOIS queries to respect rate limits
- CLI now displays WHOIS data including registrar, important dates, and status
- New example in `examples/whois-usage.ts` demonstrating WHOIS functionality
- `WhoisData` interface exported for TypeScript users
- Comprehensive error handling with helpful suggestions for WHOIS-related issues

### Changed

- Enhanced `fetchDomainInfo` to include WHOIS data
- Made WHOIS data retrieval resilient to failures (won't prevent other data from being returned)
- Improved CLI error messages for WHOIS-specific errors

## [2.2.2] - 2025-03-03

### Changed

- Improved error handling in CLI
- Improved error handling in the `fetchDomainInfo` function
- Added helpful error suggestions in CLI output to assist users in troubleshooting common issues
- Enhanced error messages with more specific details about failure causes
- Fixed linter warnings in the codebase
- Improved TypeScript type definitions for SSL certificate data
- Fixed certificate issuer display to prioritize Organization name over Common Name
- Updated README.md with enhanced error handling examples and certificate issuer details
- Updated package description and keywords to better reflect the project's capabilities

## [2.2.1] - 2025-02-27

### Changed

- Updated the README.md

## [2.2.0] - 2025-02-27

### Added

- Added PEM-encoded certificate access with new properties in the `sslData` object:
  - `certificate`: The server's PEM-encoded certificate
  - `intermediateCertificate`: The PEM-encoded intermediate certificate (if available)
  - `rootCertificate`: The PEM-encoded root certificate (if available)
- Added human-readable certificate details in a new `details` property:
  - `subject`: Formatted readable subject name
  - `issuer`: Formatted readable issuer name
  - `validFrom`: Certificate validity start date as JavaScript Date object
  - `validTo`: Certificate validity end date as JavaScript Date object
- New example in documentation showing how to save certificates to files and access the human-readable details

### Changed

- Enhanced the certificate data extraction process to include PEM formats
- Improved type definitions for better TypeScript support

## [2.1.0] - 2025-02-27

### Added

- Support for subdomains like `blog.example.com`
- New utility functions `extractSubdomain` and `getRootDomain` to work with subdomain structures
- Intelligent DNS record handling for subdomains: A and CNAME records are fetched from the subdomain, while MX, TXT, NS, and SOA records are fetched from the root domain
- New example demonstrating subdomain functionality: `examples/subdomain-usage.ts`
- Enhanced CLI with subdomain detection and helpful messages for subdomain queries
- Updated documentation with comprehensive subdomain examples and explanations

### Changed

- DNS resolution logic improved to handle subdomain hierarchies
- CLI help text expanded to include subdomain usage examples

## [2.0.1] - 2025-02-27

### Fixed

- ESM compatibility issue with chalk package by downgrading to a CommonJS compatible version
- Error `ERR_REQUIRE_ESM` when running CLI with ts-node due to chalk v5+ being ESM-only while project uses CommonJS

## [2.0.0] - 2025-02-27

### Added

- CLI interface for running queries directly from the command line
- Support for custom request options (timeout, headers, redirects)
- Comprehensive documentation with advanced usage examples
- Improved test coverage with real network tests

### Changed

- Enhanced error handling with specific error messages for different failure scenarios
- Improved TypeScript typings for better IDE support
- Updated all dependencies to their latest versions
- Restructured the codebase for better maintainability

### Fixed

- Issues with DNS resolution error handling
- Performance bottlenecks in HTTPS requests
- Reliability issues when fetching data from servers with non-standard configurations

### Security

- Fixed high severity vulnerability in braces package (GHSA-grv7-fg5c-xmjg) related to uncontrolled resource consumption
- Fixed moderate severity vulnerability in micromatch package (GHSA-952p-6rrq-rcjv) related to ReDoS
- Updated multiple dependencies to address potential security issues

## [1.2.0] - 2023-06-22

### Fixed

- Bug that caused the `fetchDomainInfo` function to not return the correct data
- Typescript errors

## [1.1.1] - 2023-06-21

### Fixed

- Bug that caused circular json objects to not return the correct data

### Updated

- Updated the README.md
- Updated dependencies to the latest version
- Tests

### Added

- New functions to format and validate data returned by the `fetchDomainInfo` function
- New tests for the new functions

## [1.1.0] - 2023-05-23

### Breaking

- The `IDomainInfo` interface has been renamed to `DomainInfo` so the `fetchDomainInfo` function now returns a `DomainInfo` object instead of an `IDomainInfo` object.

### Updated

- Updated the README.md
- Updated the package.json keywords
- Updated the package.json description
- Updated the installed packages to the latest version

### Added

- New HTTP Status Codes to the DomainInfo Object
- Domains will now be formatted to lowercase before fetching the information
- Domains that start with `http://`, `https://` or `www` will now be stripped of the protocol before fetching the information
- New Tests for the new HTTP Status Codes

## [1.0.8] - 2023-03-19

### Updated

- Sorting of the Badges in the README.md

## [1.0.7] - 2023-03-19

### Added

- More Badges to the README.md

## [1.0.6] - 2023-03-19

### Fixed

- Bug that generated double workflow runs

## [1.0.5] - 2023-03-19

### Fixed

- Bug that caused the workflow to not generate a new release with the correct version

## [1.0.4] - 2023-03-19

### Fixed

- Bug that caused the workflow to skip the release

## [1.0.3] - 2023-03-19

### Added

- New Tokens for Workflow in the README.md

## [1.0.1] - 2023-03-19

### Fixed

- Bugfix in Workflow

## [1.0.0] - 2023-03-18

### Added

- Initial release features
