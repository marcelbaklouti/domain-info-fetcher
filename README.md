# domain-info-fetcher

[![CI](https://github.com/marcelbaklouti/domain-info-fetcher/actions/workflows/ci.yml/badge.svg)](https://github.com/marcelbaklouti/domain-info-fetcher/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/domain-info-fetcher.svg)](https://www.npmjs.com/package/domain-info-fetcher)
[![License](https://img.shields.io/github/license/marcelbaklouti/domain-info-fetcher.svg)](https://github.com/marcelbaklouti/domain-info-fetcher/blob/main/LICENCE)

Give it a domain name. It tells you how healthy and secure that domain is, in plain words, and what
to fix.

```bash
pnpm dlx domain-info-fetcher example.com
```

![Report for a single domain](docs/images/report.png)

_Screenshots show the tool running against a local demo environment (`example.test`)._

## What it checks

| Check            | What you learn                                                                              |
| ---------------- | ------------------------------------------------------------------------------------------- |
| **Certificate**  | Who issued it, when it expires, whether browsers trust it, whether it fits the domain       |
| **TLS**          | Which TLS versions are on, which cipher is used, whether old insecure versions are still on |
| **Post-quantum** | Whether the connection is safe against future quantum computers, with steps to fix it       |
| **HTTP**         | Status code, redirects, HTTP to HTTPS redirect, security headers such as HSTS and CSP       |
| **DNS**          | A, AAAA, CNAME, MX, TXT, NS, SOA, CAA and HTTPS records, DNSSEC                             |
| **Email**        | SPF, DMARC, DKIM and MTA-STS, the settings that stop others from sending mail in your name  |
| **Registration** | Registrar, creation and expiry date, status (RDAP, with WHOIS as fallback)                  |

Every problem becomes a **finding** with a severity and a recommendation. All findings together
give a **score** from 0 to 100 and a **grade** from A to F. Agent readiness gets its own
**level** from 0 to 5.

```mermaid
flowchart LR
    D([Domain name]) --> T[TLS and certificate]
    D --> H[HTTP]
    D --> N[DNS]
    D --> E[Email]
    D --> R[Registration]
    D --> A[Agent readiness]
    T --> P[Post-quantum assessment]
    N --> P
    T & H & N & E & R & P --> F[Findings]
    F --> S([Score and grade])
    A --> L([Level 0 to 5])
```

All checks run at the same time. If one check fails, you still get the results of the others.

## Install

You need Node.js 22.13 or newer.

```bash
pnpm add domain-info-fetcher   # or: npm install domain-info-fetcher
```

Or run it once without installing:

```bash
pnpm dlx domain-info-fetcher example.com
```

## Use it on the command line

```bash
# Full report
domain-info-fetcher example.com

# Only what you care about
domain-info-fetcher example.com --only tls
domain-info-fetcher example.com --only dns,email

# Several domains, as a summary table
domain-info-fetcher example.com example.org example.net

# Domains from a file (one per line, lines starting with # are ignored)
domain-info-fetcher --file domains.txt

# Save a report
domain-info-fetcher example.com --format markdown --out report.md
domain-info-fetcher --file domains.txt --format csv --out report.csv

# Machine readable
domain-info-fetcher example.com --json | jq '.tls.certificate.daysRemaining'
```

## One screen per check

Run a single check with `--only`. Each one answers one question.

### Is my certificate fine?

```bash
domain-info-fetcher example.com --only tls
```

![TLS and certificate check](docs/images/tls.png)

### Does my site send the right security headers?

```bash
domain-info-fetcher example.com --only http
```

![HTTP check](docs/images/http.png)

### Is my DNS set up well?

```bash
domain-info-fetcher example.com --only dns
```

![DNS check](docs/images/dns.png)

### Can someone send email in my name?

```bash
domain-info-fetcher example.com --only email
```

![Email security check](docs/images/email.png)

### When does my domain expire?

```bash
domain-info-fetcher example.com --only registration
```

![Registration check](docs/images/registration.png)

### Is my site ready for AI agents?

```bash
domain-info-fetcher example.com --only agent
```

![Agent readiness check](docs/images/agent.png)

More about this check: **[Agent readiness guide](docs/agent-readiness.md)**.

### Monitoring and CI

The command can fail on purpose, so a cron job or pipeline notices problems for you.

```bash
domain-info-fetcher --file domains.txt --cert-days 21 --fail-on high
```

![Monitoring several domains](docs/images/monitoring.png)

| Option                 | The command exits with code 2 when ...                          |
| ---------------------- | --------------------------------------------------------------- |
| `--cert-days <n>`      | a certificate expires within `n` days                           |
| `--domain-days <n>`    | a domain registration expires within `n` days                   |
| `--fail-on <severity>` | a finding has this severity or higher (`info` up to `critical`) |
| `--min-score <n>`      | the score is below `n`                                          |

| Exit code | Meaning                                  |
| --------- | ---------------------------------------- |
| 0         | Everything was checked, no threshold hit |
| 1         | At least one domain could not be checked |
| 2         | A threshold was violated                 |
| 64        | The command line was invalid             |

Example for GitHub Actions:

```yaml
- name: Check our domains
  run: npx domain-info-fetcher --file domains.txt --cert-days 21 --fail-on high --quiet
```

### All options

| Option                          | What it does                                                            |
| ------------------------------- | ----------------------------------------------------------------------- |
| `--only <list>`                 | Run only these checks: `tls`, `http`, `dns`, `email`, `registration`    |
| `--skip <list>`                 | Run everything except these checks                                      |
| `--quick`                       | Faster: no TLS version probes, no registration lookup                   |
| `--no-protocol-probe`           | Do not test which TLS versions the server accepts                       |
| `--no-pq-probe`                 | Do not test post-quantum key exchange                                   |
| `-f, --file <path>`             | Read domains from a file, `-` reads from stdin                          |
| `-c, --concurrency <n>`         | Domains checked in parallel (default 5)                                 |
| `--format <name>`               | `table`, `json`, `ndjson`, `csv`, `markdown` or `sarif`                 |
| `--json`                        | Short for `--format json`                                               |
| `-o, --out <path>`              | Write the report to a file                                              |
| `--details`                     | Full report per domain when several domains are checked                 |
| `--raw`                         | Include certificate PEM and raw registration data                       |
| `-q, --quiet`                   | No progress output                                                      |
| `--no-color`                    | Plain text (the `NO_COLOR` variable works too)                          |
| `--timeout <ms>`                | Timeout per network operation (default 10000)                           |
| `--retries <n>`                 | Retries for temporary failures (default 1)                              |
| `--dns-server <ip>`             | DNS server to use, repeatable                                           |
| `--resolve-to <ip>`             | Connect to this IP instead of the DNS result, to test a server directly |
| `--port <n>`, `--http-port <n>` | HTTPS port (default 443) and HTTP port (default 80)                     |
| `--ca <file>`                   | Extra trusted CA certificate for internal certificate authorities       |
| `--registration-source <name>`  | `auto`, `rdap` or `whois`                                               |
| `--whois-server <host>`         | WHOIS server to query                                                   |
| `--dkim-selector <name>`        | DKIM selector to look up, repeatable                                    |

The report goes to stdout, progress and messages go to stderr.

A threshold needs its check: `--cert-days` together with `--skip tls` is rejected. When a check
that you asked for cannot run, for example because the site is down, the command exits with code 1
instead of reporting success.

## Use it in code

```ts
import { fetchDomainInfo } from 'domain-info-fetcher';

const info = await fetchDomainInfo('example.com');

console.log(info.score); // { value: 87, grade: 'B' }
console.log(info.tls?.certificate.daysRemaining); // 73
console.log(info.postQuantum?.status); // 'vulnerable' | 'partial' | 'safe' | 'unknown'
console.log(info.agent?.level, info.agent?.levelName); // 3 'Agent-Readable'

for (const finding of info.findings) {
  console.log(finding.severity, finding.title, finding.recommendation);
}
```

It works the same with `require`:

```js
const { fetchDomainInfo } = require('domain-info-fetcher');
```

### The functions you will use most

| Function                                     | Returns                                                     |
| -------------------------------------------- | ----------------------------------------------------------- |
| `fetchDomainInfo(domain, options?)`          | Everything about one domain                                 |
| `fetchMultipleDomainInfo(domains, options?)` | Results for many domains plus a summary                     |
| `checkCertificate(domain, options?)`         | Only TLS and certificate data, the fastest check            |
| `checkPostQuantum(domain, options?)`         | Only the post-quantum assessment                            |
| `formatReport(result, format?, options?)`    | A report as text: table, JSON, NDJSON, CSV, Markdown, SARIF |
| `parseDomain(input)`                         | A cleaned domain name with its registrable domain           |

You can pass a domain in any common form: `example.com`, `https://www.example.com/page`,
`EXAMPLE.com:443` or `müller.de`.

### Many domains at once

```ts
import { fetchMultipleDomainInfo, formatReport } from 'domain-info-fetcher';

const report = await fetchMultipleDomainInfo(['example.com', 'example.org'], {
  concurrency: 10,
  onProgress: ({ completed, total, domain }) => console.log(`${completed}/${total} ${domain}`),
});

console.log(report.summary); // { total, succeeded, failed, averageScore, findingsBySeverity, durationMs }
console.log(formatReport(report, 'markdown'));
```

One broken domain never stops the others. Each entry in `report.results` is either
`{ ok: true, info }` or `{ ok: false, error }`.

### Certificate expiry check

```ts
import { checkCertificate } from 'domain-info-fetcher';

const { certificate, trusted } = await checkCertificate('example.com');
if (!trusted || certificate.daysRemaining < 21) {
  console.warn(`Renew the certificate for ${certificate.commonName}`);
}
```

### What you get back

```ts
interface DomainInfo {
  domain: DomainName; // cleaned name, registrable domain, subdomain
  tls: TlsInfo | null; // protocol, cipher, certificate, chain, supported TLS versions
  http: HttpInfo | null; // status, redirects, headers, security headers
  dns: DnsInfo | null; // records, CAA, HTTPS record, DNSSEC
  email: EmailInfo | null; // MX, SPF, DMARC, DKIM, MTA-STS
  registration: RegistrationInfo | null; // registrar, dates, status
  postQuantum: PostQuantumAssessment | null; // status, notices, migration steps
  agent: AgentReadinessInfo | null; // level 0 to 5, checks, next steps
  findings: Finding[]; // sorted by severity
  score: { value: number; grade: 'A' | 'B' | 'C' | 'D' | 'F' };
  errors: SectionError[]; // checks that could not run
  fetchedAt: string;
  durationMs: number;
}
```

A check that was not requested or could not run is `null`. Failed checks are listed in `errors`.
`fetchDomainInfo` only throws for invalid input or when you abort it. All dates are ISO strings, so
the result can be stored as JSON as it is. Full type definitions ship with the package.

### Options

| Option               | Default      | What it does                                                                         |
| -------------------- | ------------ | ------------------------------------------------------------------------------------ |
| `sections`           | all          | Which checks run: `'tls'`, `'http'`, `'dns'`, `'email'`, `'registration'`, `'agent'` |
| `timeout`            | `10000`      | Milliseconds per network operation                                                   |
| `retries`            | `1`          | Retries for temporary failures, with growing pauses                                  |
| `signal`             |              | An `AbortSignal` to cancel the lookup                                                |
| `headers`            |              | Extra HTTP request headers                                                           |
| `followRedirects`    | `true`       | Follow HTTP redirects, up to `maxRedirects` (default 5)                              |
| `dnsServers`         | system       | DNS servers to ask, for example `['1.1.1.1']`                                        |
| `resolveTo`          |              | Connect to this IP address instead of the DNS result                                 |
| `ports`              | 443 and 80   | `{ https, http }`                                                                    |
| `ca`                 |              | Extra trusted CA certificates in PEM format                                          |
| `probeProtocols`     | `true`       | Test which TLS versions the server accepts                                           |
| `probePostQuantum`   | `true`       | Test post-quantum key exchange                                                       |
| `dkimSelectors`      | common names | DKIM selectors to look up                                                            |
| `registrationSource` | `'auto'`     | `'auto'` (RDAP, then WHOIS), `'rdap'` or `'whois'`                                   |
| `cache`              | `true`       | Cache registration data for `cacheTtl` milliseconds (default one hour)               |
| `includeRaw`         | `false`      | Add certificate PEMs and raw RDAP or WHOIS data                                      |

`fetchMultipleDomainInfo` additionally accepts `concurrency` (default 5) and `onProgress`.

## Post-quantum notice

Quantum computers will be able to break the encryption that protects most websites today. An
attacker can already record traffic now and decrypt it later. `domain-info-fetcher` tells you if a
domain is exposed to that, and prints the steps to fix it.

![Post-quantum check](docs/images/post-quantum.png)

| Status       | Meaning                                                                                                                             |
| ------------ | ----------------------------------------------------------------------------------------------------------------------------------- |
| `vulnerable` | The key exchange is classical only. Recorded traffic can be decrypted later.                                                        |
| `partial`    | The key exchange is post-quantum (hybrid ML-KEM). Certificates are still classical. This is the best state on the public web today. |
| `safe`       | Key exchange and certificates are post-quantum.                                                                                     |
| `unknown`    | The check could not run on this Node.js version.                                                                                    |

When something is not post-quantum secure you get a notice in the CLI report, in
`info.postQuantum.notices` and in `info.findings`. Each notice contains the migration steps.

```ts
import { checkPostQuantum } from 'domain-info-fetcher';

const assessment = await checkPostQuantum('example.com');
for (const notice of assessment.notices) {
  console.log(notice.title);
  notice.migration.forEach((step) => console.log(' -', step));
}
```

The short version of the migration:

1. Enable TLS 1.3.
2. Run TLS software with ML-KEM support (OpenSSL 3.5+, BoringSSL, AWS-LC, Go 1.24+), or enable
   post-quantum at your CDN.
3. Offer the hybrid group `X25519MLKEM768` first, keep `X25519` as fallback.
4. Run the check again.

Server configurations and details: **[Post-quantum migration guide](docs/post-quantum-migration.md)**.

The post-quantum check needs Node.js 22.20 or newer (OpenSSL 3.5). On older versions the status is
`unknown`.

## Agent readiness

AI agents search, read and buy for people. They need signals that a normal visitor never sees:
which crawlers are welcome, whether pages are available as Markdown, which APIs and MCP servers
exist and how to sign in. `domain-info-fetcher` runs 25 checks in five groups and tells you the
level your site has reached and what to add for the next one.

```mermaid
flowchart LR
    L0["0 Not Ready"] --> L1["1 Basic Web Presence"] --> L2["2 Bot-Aware"] --> L3["3 Agent-Readable"] --> L4["4 Agent-Integrated"] --> L5["5 Agent-Native"]
```

| Group                       | Checks                                                                                                                                                        |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Discoverability             | robots.txt, sitemap, Link headers, DNS for AI Discovery                                                                                                       |
| Content accessibility       | Markdown negotiation, llms.txt, search for agents                                                                                                             |
| Bot access control          | AI bot rules, Content Signals, Web Bot Auth                                                                                                                   |
| API, auth and MCP discovery | MCP Server Card, A2A Agent Card, Agent Skills, WebMCP, API catalog, OAuth discovery, OAuth protected resource, Auth.md, ARD manifest, Personal Agent Protocol |
| Commerce                    | x402, MPP, UCP, ACP, AP2                                                                                                                                      |

```ts
import { checkAgentReadiness } from 'domain-info-fetcher';

const agent = await checkAgentReadiness('example.com');
console.log(`Level ${agent.level}: ${agent.levelName}`);
console.log(agent.nextLevel?.requirements);
```

The level does not change the security score. The checks and level rules follow
[isitagentready.com](https://isitagentready.com/), so results are comparable. Details and all
pass criteria: **[Agent readiness guide](docs/agent-readiness.md)**.

## How the score works

Every domain starts at 100 points. Each finding subtracts points:

| Severity   | Points | Example                                                 |
| ---------- | ------ | ------------------------------------------------------- |
| `critical` | 40     | Certificate or domain registration expired              |
| `high`     | 20     | Certificate not trusted, SPF allows every sender        |
| `medium`   | 10     | No HSTS, no DMARC, key exchange not post-quantum secure |
| `low`      | 3      | No CSP, no CAA record, no DNSSEC                        |
| `info`     | 0      | No IPv6, certificates use classical signatures          |

Grades: A from 90, B from 80, C from 65, D from 50, F below.

A check that could not run also becomes a finding, so a site that is down never gets a better score
than a site that works. Expiry warnings for certificates follow the lifetime of the certificate:
90-day certificates warn 30 days before the end, short-lived certificates later.

## Good to know

- The tool only reads public information. It sends normal DNS queries, TLS handshakes and one HTTP
  request per hop. A full check opens several short TLS connections to test versions and
  post-quantum support. Use `--quick` or `--no-protocol-probe` to reduce that.
- The agent readiness check adds about 30 GET requests. `--quick` or `--skip agent` leaves it out.
- Cookies sent by the server are never included in the result. Custom request headers are not
  forwarded when a redirect leads to another site.
- Text from remote servers is cleaned of terminal control characters before it is printed.
- If you run the library on a server for other people, be aware that it follows redirects and
  WHOIS referrals to hosts named by the checked domain.
- Registration data of some country domains is limited or not public. RDAP and WHOIS servers
  limit how often you may ask, so results are cached for one hour.
- DKIM selectors cannot be listed. The tool tries common names. Pass your own with
  `--dkim-selector` or `dkimSelectors`.
- Only check domains you are allowed to check in bulk.

## Upgrading from 3.x

Version 4 renames result fields and no longer throws when a single check fails.
See the **[upgrade guide](docs/upgrading-to-v4.md)**.

## Development

```bash
pnpm install
pnpm test         # offline test suite against local TLS, DNS, WHOIS and RDAP servers
pnpm run check    # types, lint, format, tests, build, package checks
pnpm run cli example.com
```

Examples are in [`examples/`](examples). Changes are listed in the [changelog](CHANGELOG.md).

## License

[MIT](LICENCE)
