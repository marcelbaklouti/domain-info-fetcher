# Agent readiness

AI agents browse, search and buy on behalf of people. They do not look at a page the way a person
does. They need machine-readable signals: what may be crawled, where the content is, which APIs
exist and how to sign in. The agent readiness check tells you which of these signals a domain
already sends, and what to add next.

```bash
pnpm dlx domain-info-fetcher example.com --only agent
```

![Agent readiness check](images/agent.png)

The check is inspired by [isitagentready.com](https://isitagentready.com/) from Cloudflare and
uses the same checks and the same level rules, so the results are comparable. It has no relation to
Cloudflare and does not call their service. Everything is requested directly from the domain.

## The levels

The result is a level from 0 to 5. It is separate from the security score and does not change it.

```mermaid
flowchart LR
    L0["0<br/>Not Ready"] --> L1["1<br/>Basic Web Presence"]
    L1 --> L2["2<br/>Bot-Aware"]
    L2 --> L3["3<br/>Agent-Readable"]
    L3 --> L4["4<br/>Agent-Integrated"]
    L4 --> L5["5<br/>Agent-Native"]
```

| Level | Name               | What is needed                                                                                                                               |
| ----- | ------------------ | -------------------------------------------------------------------------------------------------------------------------------------------- |
| 1     | Basic Web Presence | Two of three: robots.txt, sitemap, Link headers                                                                                              |
| 2     | Bot-Aware          | Level 1 and both: AI bot rules and Content Signals in robots.txt                                                                             |
| 3     | Agent-Readable     | Level 2 and Markdown content negotiation                                                                                                     |
| 4     | Agent-Integrated   | Level 3 and one of four: MCP Server Card, A2A Agent Card, Agent Skills, API catalog                                                          |
| 5     | Agent-Native       | Level 4 and two of three: Web Bot Auth, all four integration standards, auth metadata (OAuth discovery, OAuth protected resource or Auth.md) |

The report always names the next level and the exact steps to reach it.

## The checks

Checks marked with **L** count toward the level. The others are shown for information.

### Discoverability

| Check                | What is requested                                                          | Passes when                                                                                         |
| -------------------- | -------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| robots.txt **L**     | `/robots.txt`                                                              | Plain text with at least one `User-agent` group                                                     |
| Sitemap **L**        | `Sitemap:` lines in robots.txt, `/sitemap.xml`                             | A sitemap is declared, or `/sitemap.xml` is a valid sitemap                                         |
| Link headers **L**   | `Link` response headers of the homepage                                    | A relation such as `api-catalog`, `service-desc`, `service-doc`, `describedby`, `ai-catalog` exists |
| DNS for AI Discovery | SVCB and HTTPS records at `_index._agents`, `_a2a._agents`, `_mcp._agents` | A ServiceMode record exists, directly or behind an alias                                            |

### Content accessibility

| Check                      | What is requested                     | Passes when                                    |
| -------------------------- | ------------------------------------- | ---------------------------------------------- |
| Markdown negotiation **L** | Homepage with `Accept: text/markdown` | The answer has `Content-Type: text/markdown`   |
| llms.txt                   | `/llms.txt`                           | A Markdown document with a heading is returned |
| Search for agents          | `/.well-known/search?q=about`         | Markdown search results are returned           |

`llms.txt` is not part of the isitagentready.com checks. It is included because many agents read it.

### Bot access control

| Check                 | What is requested                                | Passes when                                                          |
| --------------------- | ------------------------------------------------ | -------------------------------------------------------------------- |
| AI bot rules **L**    | robots.txt                                       | Rules exist for AI crawlers, or wildcard rules apply to all crawlers |
| Content Signals **L** | robots.txt                                       | A `Content-Signal` or `Content-Usage` directive is declared          |
| Web Bot Auth **L**    | `/.well-known/http-message-signatures-directory` | A key set with at least one public key exists                        |

Web Bot Auth only matters for sites that send bot traffic themselves, so a missing directory is
shown as optional.

The result also lists how each known AI crawler is treated (`agent.aiBots`): search crawlers such as
`OAI-SearchBot` and `Claude-SearchBot` decide whether the site shows up in AI answers, training
crawlers such as `GPTBot` and `ClaudeBot` collect training data. Blocked search crawlers are pointed
out in the report.

### API, auth and MCP discovery

| Check                          | What is requested                                                                                                                 | Passes when                                                        |
| ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| MCP Server Card **L**          | Entries in `/.well-known/ai-catalog.json`, older `/.well-known/mcp` paths                                                         | A valid server card is found                                       |
| A2A Agent Card **L**           | `/.well-known/agent-card.json`                                                                                                    | The card has name, version, skills and supportedInterfaces         |
| Agent Skills **L**             | `/.well-known/agent-skills/index.json`                                                                                            | The index lists at least one valid skill                           |
| API catalog **L**              | `/.well-known/api-catalog`                                                                                                        | A linkset with at least one API entry is returned                  |
| OAuth discovery **L**          | `/.well-known/oauth-authorization-server`, `/.well-known/openid-configuration`                                                    | Metadata with an issuer is returned                                |
| OAuth protected resource **L** | `/.well-known/oauth-protected-resource`                                                                                           | The resource identifier matches the site                           |
| Auth.md **L**                  | `/auth.md` and the OAuth metadata                                                                                                 | auth.md exists and `agent_auth` registration metadata is published |
| WebMCP                         | The homepage and its own scripts                                                                                                  | Tools are registered or forms carry `toolname`                     |
| ARD manifest                   | `/.well-known/ai-catalog.json`, `/.well-known/ard.json`, robots.txt `Agentmap`, `ai-catalog` links, `_catalog._agents` TXT record | The manifest has at least one valid entry                          |
| Personal Agent Protocol        | `/.well-known/poppy.json`                                                                                                         | The manifest is valid and bound to its OAuth issuer                |

### Commerce

| Check | What is requested       | Passes when                                             |
| ----- | ----------------------- | ------------------------------------------------------- |
| x402  | `/`, `/api`, `/api/v1`  | A route answers HTTP 402 with x402 payment requirements |
| MPP   | `/openapi.json`         | An operation carries a valid `x-payment-info` offer     |
| UCP   | `/.well-known/ucp`      | A profile with a dated version exists                   |
| ACP   | `/.well-known/acp.json` | A complete discovery document exists                    |
| AP2   | The A2A Agent Card      | The card declares the AP2 extension                     |

Commerce checks are only counted as missing for sites that look like a shop (product markup, a
known shop platform, a cart link, or one of the commerce protocols). For all other sites they are
shown as optional.

## Status values

| In the report | In the data (`status`) | Meaning                                                         |
| ------------- | ---------------------- | --------------------------------------------------------------- |
| ok            | `pass`                 | The standard is implemented                                     |
| missing       | `fail`                 | The standard was not found or is not valid                      |
| optional      | `neutral`              | Not found, and not expected for this kind of site               |
| unknown       | `unable`               | The check could not run, for example because of a network error |

## Use it in code

```ts
import { checkAgentReadiness } from 'domain-info-fetcher';

const agent = await checkAgentReadiness('example.com');

console.log(agent.level, agent.levelName); // 3 'Agent-Readable'

for (const check of agent.checks) {
  if (check.status === 'fail' && check.countsTowardLevel) {
    console.log(check.title, check.recommendation, check.specUrl);
  }
}

console.log(agent.nextLevel); // { level: 4, name: 'Agent-Integrated', instruction, requirements }
```

`fetchDomainInfo` returns the same data in `info.agent`.

## Use it in CI

```bash
pnpm dlx domain-info-fetcher example.com --only agent --min-agent-level 3
```

The command exits with code 2 when the level is lower.

## Differences to isitagentready.com

- WebMCP is detected by reading the page and its own scripts. No browser is started, so tools that
  are registered only after user interaction or by third-party scripts are not seen.
- x402 is detected from HTTP 402 answers only. The Bazaar discovery catalog is not queried.
- DNS records are queried through your DNS resolver, not through DNS over HTTPS.
- MCP servers are not connected to. Only the published server card is validated.
- The way a shop is recognized is specific to this tool.

## Good to know

The check sends about 30 GET requests to the domain, at most 6 at the same time. It never sends
POST requests and never registers anywhere. `--quick` and `--skip agent` leave it out.
