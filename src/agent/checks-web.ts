import { parseHttpsRecord } from '../dns.js';
import { DNS_RECORD_TYPES, onlyRecordsOfType, queryDnsRecords } from '../dns-wire.js';
import { DomainInfoError } from '../errors.js';
import type { HttpsRecord } from '../types.js';
import {
  asArray,
  asNonEmptyString,
  describeFailure,
  isJsonObject,
  type AgentScanContext,
  type CheckOutcome,
} from './context.js';
import {
  looksLikeHtml,
  parseLinkHeaders,
  readFrontMatter,
  readMetaContent,
  type LinkRelation,
} from './markup.js';
import {
  evaluateAiBotPolicies,
  hasWildcardRules,
  parseRobotsTxt,
  type RobotsFile,
} from './robots.js';

const AGENT_LINK_RELATIONS = new Set([
  'api-catalog',
  'service-desc',
  'service-doc',
  'service-meta',
  'describedby',
  'ai-catalog',
  'ard',
]);
const DNS_AID_ENTRYPOINTS = ['_index._agents', '_a2a._agents', '_mcp._agents'];
const SEARCH_PROBE_QUERY = 'about';

export async function loadRobots(context: AgentScanContext): Promise<RobotsFile | null> {
  const resource = await context.fetch('/robots.txt', 'text/plain, */*');
  if (!resource.successful || looksLikeHtml(resource.body, resource.contentType)) {
    return null;
  }
  return parseRobotsTxt(resource.body);
}

export async function checkRobotsTxt(context: AgentScanContext): Promise<CheckOutcome> {
  const resource = await context.fetch('/robots.txt', 'text/plain, */*');
  if (!resource.successful) {
    return describeFailure(resource, 'robots.txt');
  }
  if (looksLikeHtml(resource.body, resource.contentType)) {
    return {
      status: 'fail',
      message: '/robots.txt returns an HTML page instead of plain text',
      evidence: resource.url,
    };
  }
  const robots = parseRobotsTxt(resource.body);
  if (robots.groups.length === 0) {
    return {
      status: 'fail',
      message: 'robots.txt exists but contains no User-agent directive',
      evidence: resource.url,
    };
  }
  return {
    status: 'pass',
    message: `robots.txt exists with ${robots.groups.length} User-agent group(s)`,
    evidence: resource.url,
    notes: resource.contentType.includes('text/plain')
      ? []
      : [`Served as "${resource.contentType || 'unknown'}" instead of text/plain`],
  };
}

function isSitemapDocument(body: string): boolean {
  return /<(?:urlset|sitemapindex)[\s>]/i.test(body.slice(0, 4096));
}

export async function checkSitemap(context: AgentScanContext): Promise<CheckOutcome> {
  const robots = await loadRobots(context);
  const declaredSitemap = robots?.sitemaps[0];
  if (declaredSitemap !== undefined) {
    return {
      status: 'pass',
      message: `robots.txt declares ${robots?.sitemaps.length ?? 1} sitemap(s)`,
      evidence: declaredSitemap,
    };
  }
  const resource = await context.fetch('/sitemap.xml', 'application/xml, text/xml, */*');
  if (!resource.successful) {
    return describeFailure(resource, 'sitemap.xml');
  }
  if (!isSitemapDocument(resource.body)) {
    return {
      status: 'fail',
      message: '/sitemap.xml does not contain a urlset or sitemapindex element',
      evidence: resource.url,
    };
  }
  return {
    status: 'pass',
    message: 'sitemap.xml exists with valid structure',
    evidence: resource.url,
    notes: ['robots.txt has no Sitemap directive'],
  };
}

export function readHomepageLinks(context: AgentScanContext): LinkRelation[] {
  return parseLinkHeaders(context.homepage.headerValues.link ?? []);
}

export function checkLinkHeaders(context: AgentScanContext): CheckOutcome {
  const links = readHomepageLinks(context);
  const relations = [
    ...new Set(
      links.flatMap((link) =>
        link.relations.filter((relation) => AGENT_LINK_RELATIONS.has(relation))
      )
    ),
  ];
  if (relations.length === 0) {
    return {
      status: 'fail',
      message:
        links.length === 0
          ? 'The homepage sends no Link response header'
          : 'The homepage Link headers contain no agent-useful relation',
      evidence: context.homepage.finalUrl,
    };
  }
  return {
    status: 'pass',
    message: `Found agent-useful Link relations: ${relations.join(', ')}`,
    evidence: context.homepage.finalUrl,
  };
}

async function lookupServiceBindings(
  context: AgentScanContext,
  name: string
): Promise<HttpsRecord[]> {
  const records: HttpsRecord[] = [];
  for (const recordType of [DNS_RECORD_TYPES.SVCB, DNS_RECORD_TYPES.HTTPS]) {
    const response = await queryDnsRecords(context.dnsServers, name, recordType, context.options);
    for (const record of onlyRecordsOfType(response, recordType)) {
      try {
        records.push(parseHttpsRecord(record));
      } catch {
        continue;
      }
    }
  }
  return records;
}

export async function checkDnsAid(context: AgentScanContext): Promise<CheckOutcome> {
  const domains = [...new Set([context.domain.ascii, context.domain.registrableDomain])];
  const aliasNotes: string[] = [];
  try {
    for (const domain of domains) {
      for (const entrypoint of DNS_AID_ENTRYPOINTS) {
        const name = `${entrypoint}.${domain}`;
        const records = await lookupServiceBindings(context, name);
        if (records.some((record) => record.priority > 0)) {
          return {
            status: 'pass',
            message: `ServiceMode record found at ${name}`,
            evidence: name,
          };
        }
        for (const alias of records.filter((record) => record.priority === 0)) {
          if (alias.target === '.') {
            continue;
          }
          const targetRecords = await lookupServiceBindings(context, alias.target);
          if (targetRecords.some((record) => record.priority > 0)) {
            return {
              status: 'pass',
              message: `${name} points to ${alias.target}, which publishes a ServiceMode record`,
              evidence: name,
            };
          }
          aliasNotes.push(`${name} points to ${alias.target}, which has no ServiceMode record`);
        }
      }
    }
  } catch (error) {
    if (error instanceof DomainInfoError && error.code === 'ABORTED') {
      throw error;
    }
    return {
      status: 'unable',
      message: `DNS-AID records could not be queried: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
  return {
    status: 'fail',
    message: 'No SVCB or HTTPS record found at _index._agents, _a2a._agents or _mcp._agents',
    notes: aliasNotes,
  };
}

export async function checkMarkdownNegotiation(context: AgentScanContext): Promise<CheckOutcome> {
  const resource = await context.fetch('/', 'text/markdown');
  if (resource.error !== null) {
    return describeFailure(resource, 'The homepage');
  }
  if (!resource.successful || !resource.contentType.startsWith('text/markdown')) {
    return {
      status: 'fail',
      message: `A request with "Accept: text/markdown" returned "${resource.contentType || 'no content type'}" (HTTP ${resource.status})`,
      evidence: resource.url,
    };
  }
  return {
    status: 'pass',
    message: 'The homepage is served as Markdown on request',
    evidence: resource.url,
    notes: /\baccept\b/i.test(resource.headers.vary ?? '')
      ? []
      : ['The response has no "Vary: Accept" header, so caches may mix up HTML and Markdown'],
  };
}

export async function checkLlmsTxt(context: AgentScanContext): Promise<CheckOutcome> {
  const resource = await context.fetch('/llms.txt', 'text/markdown, text/plain, */*');
  if (!resource.successful) {
    return describeFailure(resource, 'llms.txt');
  }
  if (looksLikeHtml(resource.body, resource.contentType) || !/^#\s+\S/m.test(resource.body)) {
    return {
      status: 'fail',
      message: '/llms.txt is not a Markdown document with a heading',
      evidence: resource.url,
    };
  }
  return {
    status: 'pass',
    message: 'llms.txt exists',
    evidence: resource.url,
    notes: /\]\(\S+\)/.test(resource.body) ? [] : ['The file contains no links to pages'],
  };
}

export async function checkSearchForAgents(context: AgentScanContext): Promise<CheckOutcome> {
  const advertisedInHtml = readMetaContent(context.homepage.body, 'agent:endpoint') !== null;
  const markdownHomepage = await context.fetch('/', 'text/markdown');
  const frontMatter = markdownHomepage.contentType.startsWith('text/markdown')
    ? readFrontMatter(markdownHomepage.body)
    : null;
  const advertisedInMarkdown = frontMatter !== null && /^agent:\s*$/m.test(frontMatter);
  const notes = [
    advertisedInHtml || advertisedInMarkdown
      ? 'The endpoint is advertised on the homepage'
      : 'The endpoint is not advertised with agent: meta tags or Markdown front-matter',
  ];
  const resource = await context.fetch(
    `/.well-known/search?q=${SEARCH_PROBE_QUERY}`,
    'text/markdown'
  );
  if (!resource.successful) {
    return { ...describeFailure(resource, 'Search endpoint'), notes };
  }
  const isSearchResponse =
    resource.contentType.startsWith('text/markdown') &&
    (resource.headers['accept-query'] !== undefined ||
      /^\s*(?:---[\s\S]*?---\s*)?#\s+search results/i.test(resource.body));
  if (!isSearchResponse) {
    return {
      status: 'fail',
      message: 'The search endpoint returned a page instead of search results',
      evidence: resource.url,
      notes,
    };
  }
  return {
    status: 'pass',
    message: 'The search endpoint returns Markdown search results',
    evidence: resource.url,
    notes,
  };
}

export async function checkAiBotRules(context: AgentScanContext): Promise<CheckOutcome> {
  const robots = await loadRobots(context);
  if (robots === null) {
    return { status: 'fail', message: 'No valid robots.txt, so no AI bot rules are declared' };
  }
  const policies = evaluateAiBotPolicies(robots);
  const specificBots = policies.filter((policy) => policy.source === 'specific');
  const blockedSearchBots = policies
    .filter((policy) => policy.purpose === 'search' && policy.access === 'blocked')
    .map((policy) => policy.userAgent);
  const notes =
    blockedSearchBots.length === 0
      ? []
      : [
          `AI search crawlers are blocked from the homepage: ${blockedSearchBots.join(', ')}. The site will not appear in their answers.`,
        ];
  if (specificBots.length > 0) {
    return {
      status: 'pass',
      message: `robots.txt has rules for ${specificBots.length} AI crawler(s): ${specificBots
        .slice(0, 6)
        .map((policy) => policy.userAgent)
        .join(', ')}${specificBots.length > 6 ? ', ...' : ''}`,
      notes,
    };
  }
  if (hasWildcardRules(robots)) {
    return {
      status: 'pass',
      message: 'No AI-specific rules; the wildcard rules apply to all crawlers including AI bots',
      notes,
    };
  }
  return {
    status: 'fail',
    message: 'robots.txt has no rules for AI crawlers and no wildcard rules',
  };
}

export async function checkContentSignals(context: AgentScanContext): Promise<CheckOutcome> {
  const robots = await loadRobots(context);
  if (robots === null) {
    return { status: 'fail', message: 'No valid robots.txt, so no Content Signals are declared' };
  }
  const [firstSignal] = robots.contentSignals;
  if (firstSignal === undefined) {
    return {
      status: 'fail',
      message: 'robots.txt has no Content-Signal or Content-Usage directive',
    };
  }
  return {
    status: 'pass',
    message: `${robots.contentSignals.length} content usage directive(s) found: ${Object.entries(
      firstSignal.preferences
    )
      .map(([key, value]) => `${key}=${value}`)
      .join(', ')}`,
  };
}

export async function checkWebBotAuth(context: AgentScanContext): Promise<CheckOutcome> {
  const { resource, value } = await context.fetchJson(
    '/.well-known/http-message-signatures-directory',
    'application/http-message-signatures-directory+json, application/json'
  );
  if (resource.error !== null) {
    return describeFailure(resource, 'Web Bot Auth directory');
  }
  const keys = isJsonObject(value) ? asArray(value.keys).filter(isJsonObject) : [];
  const publicKeys = keys.filter(
    (key) => asNonEmptyString(key.kty) !== null && key.d === undefined
  );
  if (!resource.successful || publicKeys.length === 0) {
    return {
      status: 'neutral',
      message:
        keys.length > publicKeys.length
          ? 'The key directory exposes private key material'
          : 'No Web Bot Auth key directory (only needed for sites that send bot traffic)',
      evidence: resource.url,
    };
  }
  return {
    status: 'pass',
    message: `Web Bot Auth directory publishes ${publicKeys.length} public key(s)`,
    evidence: resource.url,
  };
}
