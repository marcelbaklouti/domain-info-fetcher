import { DNS_RECORD_TYPES, onlyRecordsOfType, queryDnsRecords } from '../dns-wire.js';
import { DomainInfoError } from '../errors.js';
import {
  asArray,
  asNonEmptyString,
  describeFailure,
  isJsonObject,
  type AgentScanContext,
  type CheckOutcome,
  type FetchedResource,
} from './context.js';
import { loadRobots, readHomepageLinks } from './checks-web.js';
import { looksLikeHtml, readHtmlLinks, readHtmlTags } from './markup.js';

const JSON_ACCEPT = 'application/json';
const SERVER_CARD_MEDIA_TYPE = 'application/mcp-server-card+json';
const LEGACY_SERVER_CARD_PATHS = [
  '/.well-known/mcp/server-card.json',
  '/.well-known/mcp/server-cards.json',
  '/.well-known/mcp.json',
];
const CATALOG_PATHS = ['/.well-known/ai-catalog.json', '/.well-known/ard.json'];
const CATALOG_LINK_RELATIONS = ['ai-catalog', 'ard'];
const AGENT_SKILLS_SCHEMA = 'https://schemas.agentskills.io/discovery/0.2.0/schema.json';
const SKILL_NAME_PATTERN = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const SKILL_DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/;
const AUTHORIZATION_SERVER_PATH = '/.well-known/oauth-authorization-server';
const MAXIMUM_INSPECTED_SCRIPTS = 8;

interface CatalogEntry {
  identifier: string;
  type: string;
  url: string | null;
  data: unknown;
  displayName: string | null;
}

interface Catalog {
  resource: FetchedResource;
  document: Record<string, unknown>;
  validEntries: CatalogEntry[];
  entryCount: number;
  source: string;
}

function readCatalogEntries(document: Record<string, unknown>): CatalogEntry[] {
  const entries: CatalogEntry[] = [];
  for (const entry of asArray(document.entries)) {
    if (!isJsonObject(entry)) {
      continue;
    }
    const identifier = asNonEmptyString(entry.identifier);
    const type = asNonEmptyString(entry.type);
    const url = asNonEmptyString(entry.url);
    const hasData = entry.data !== undefined && entry.data !== null;
    if (identifier === null || type === null || (url !== null) === hasData) {
      continue;
    }
    entries.push({
      identifier,
      type: type.toLowerCase(),
      url,
      data: entry.data,
      displayName: asNonEmptyString(entry.displayName),
    });
  }
  return entries;
}

async function lookupCatalogTxtRecord(context: AgentScanContext): Promise<string | null> {
  try {
    const name = `_catalog._agents.${context.domain.ascii}`;
    const response = await queryDnsRecords(
      context.dnsServers,
      name,
      DNS_RECORD_TYPES.TXT,
      context.options
    );
    for (const record of onlyRecordsOfType(response, DNS_RECORD_TYPES.TXT)) {
      let text = '';
      let offset = 0;
      while (offset < record.data.length) {
        const length = record.data[offset] ?? 0;
        text += record.data.toString('utf8', offset + 1, offset + 1 + length);
        offset += 1 + length;
      }
      const match = /(?:^|[;\s])url=(https:\/\/\S+)/i.exec(text);
      if (match?.[1] !== undefined) {
        return match[1];
      }
    }
  } catch (error) {
    if (error instanceof DomainInfoError && error.code === 'ABORTED') {
      throw error;
    }
  }
  return null;
}

async function listCatalogCandidates(
  context: AgentScanContext
): Promise<{ target: string; source: string }[]> {
  const candidates = CATALOG_PATHS.map((path) => ({ target: path, source: 'well-known path' }));
  const robots = await loadRobots(context);
  for (const agentmap of robots?.agentmaps ?? []) {
    candidates.push({ target: agentmap, source: 'robots.txt Agentmap directive' });
  }
  const links = [
    ...readHomepageLinks(context).map((link) => ({ link, source: 'Link header' })),
    ...readHtmlLinks(context.homepage.body).map((link) => ({ link, source: 'HTML link element' })),
  ];
  for (const { link, source } of links) {
    if (link.relations.some((relation) => CATALOG_LINK_RELATIONS.includes(relation))) {
      candidates.push({ target: link.href, source });
    }
  }
  const txtUrl = await lookupCatalogTxtRecord(context);
  if (txtUrl !== null) {
    candidates.push({ target: txtUrl, source: '_catalog._agents TXT record' });
  }
  return candidates;
}

const catalogsByContext = new WeakMap<AgentScanContext, Promise<Catalog | null>>();

async function findCatalog(context: AgentScanContext): Promise<Catalog | null> {
  const seenTargets = new Set<string>();
  for (const { target, source } of await listCatalogCandidates(context)) {
    if (seenTargets.has(target)) {
      continue;
    }
    seenTargets.add(target);
    const { resource, value } = await context.fetchJson(
      target,
      'application/ai-catalog+json, application/json'
    );
    if (!resource.successful || !isJsonObject(value) || !Array.isArray(value.entries)) {
      continue;
    }
    return {
      resource,
      document: value,
      validEntries: readCatalogEntries(value),
      entryCount: value.entries.length,
      source,
    };
  }
  return null;
}

export function loadCatalog(context: AgentScanContext): Promise<Catalog | null> {
  let catalog = catalogsByContext.get(context);
  if (catalog === undefined) {
    catalog = findCatalog(context);
    catalogsByContext.set(context, catalog);
  }
  return catalog;
}

export async function checkArd(context: AgentScanContext): Promise<CheckOutcome> {
  const catalog = await loadCatalog(context);
  if (catalog === null) {
    return {
      status: 'fail',
      message:
        'No capability manifest found at /.well-known/ai-catalog.json or /.well-known/ard.json',
    };
  }
  if (catalog.validEntries.length === 0) {
    return {
      status: 'fail',
      message: `The manifest lists ${catalog.entryCount} entr${catalog.entryCount === 1 ? 'y' : 'ies'}, none with identifier, type and exactly one of url or data`,
      evidence: catalog.resource.url,
    };
  }
  const notes: string[] = [];
  if (asNonEmptyString(catalog.document.specVersion) === null) {
    notes.push('The manifest has no specVersion');
  }
  const unnamedEntries = catalog.validEntries.filter((entry) => entry.displayName === null).length;
  if (unnamedEntries > 0) {
    notes.push(
      `${unnamedEntries} entr${unnamedEntries === 1 ? 'y has' : 'ies have'} no displayName`
    );
  }
  if (!catalog.resource.contentType.includes('application/ai-catalog+json')) {
    notes.push('The manifest is not served as application/ai-catalog+json');
  }
  return {
    status: 'pass',
    message: `Capability manifest lists ${catalog.validEntries.length} agentic resource(s), found via ${catalog.source}`,
    evidence: catalog.resource.url,
    notes,
  };
}

function describeServerCard(card: unknown): { shape: 'final' | 'legacy'; name: string } | null {
  const listedCards: unknown[] = Array.isArray(card)
    ? card
    : isJsonObject(card)
      ? [...asArray(card.serverCards), ...asArray(card.cards), ...asArray(card.servers)]
      : [];
  const candidate = listedCards[0] ?? card;
  if (!isJsonObject(candidate)) {
    return null;
  }
  const name = asNonEmptyString(candidate.name);
  const isFinalCard =
    asNonEmptyString(candidate.$schema) !== null &&
    name !== null &&
    name.split('/').length === 2 &&
    asNonEmptyString(candidate.version) !== null &&
    asNonEmptyString(candidate.description) !== null;
  if (isFinalCard) {
    return { shape: 'final', name };
  }
  const legacyName =
    (isJsonObject(candidate.serverInfo) ? asNonEmptyString(candidate.serverInfo.name) : null) ??
    name;
  return legacyName === null ? null : { shape: 'legacy', name: legacyName };
}

export async function checkMcpServerCard(context: AgentScanContext): Promise<CheckOutcome> {
  const catalog = await loadCatalog(context);
  const cardAccept = `${SERVER_CARD_MEDIA_TYPE}, application/json`;
  for (const entry of catalog?.validEntries ?? []) {
    if (entry.type !== SERVER_CARD_MEDIA_TYPE) {
      continue;
    }
    let card = entry.data;
    let evidence = catalog?.resource.url ?? null;
    if (entry.url !== null) {
      const fetched = await context.fetchJson(entry.url, cardAccept);
      card = fetched.resource.successful ? fetched.value : undefined;
      evidence = fetched.resource.url;
    }
    const description = describeServerCard(card);
    if (description !== null) {
      return {
        status: 'pass',
        message: `MCP Server Card "${description.name}" is listed in the AI catalog`,
        evidence,
        notes:
          description.shape === 'legacy'
            ? [
                'The card uses a draft shape. Add $schema, a reverse-DNS name, version and description.',
              ]
            : [],
      };
    }
  }
  for (const path of LEGACY_SERVER_CARD_PATHS) {
    const { resource, value } = await context.fetchJson(path, cardAccept);
    const description = resource.successful ? describeServerCard(value) : null;
    if (description !== null) {
      return {
        status: 'pass',
        message: `MCP Server Card "${description.name}" found at ${path}`,
        evidence: resource.url,
        notes: [
          'The card is served at a path from before SEP-2127. List it in /.well-known/ai-catalog.json.',
        ],
      };
    }
  }
  return { status: 'fail', message: 'No MCP Server Card found' };
}

export async function loadAgentCard(
  context: AgentScanContext
): Promise<{ resource: FetchedResource; card: Record<string, unknown> | null }> {
  const { resource, value } = await context.fetchJson('/.well-known/agent-card.json', JSON_ACCEPT);
  return { resource, card: resource.successful && isJsonObject(value) ? value : null };
}

export async function checkA2aAgentCard(context: AgentScanContext): Promise<CheckOutcome> {
  const { resource, card } = await loadAgentCard(context);
  if (card === null) {
    return resource.successful
      ? {
          status: 'fail',
          message: 'The A2A Agent Card is not a JSON object',
          evidence: resource.url,
        }
      : describeFailure(resource, 'A2A Agent Card');
  }
  const missingRequired = [
    asNonEmptyString(card.name) === null ? 'name' : null,
    asNonEmptyString(card.version) === null ? 'version' : null,
    Array.isArray(card.skills) ? null : 'skills',
    Array.isArray(card.supportedInterfaces) ? null : 'supportedInterfaces',
  ].filter((field) => field !== null);
  if (missingRequired.length > 0) {
    return {
      status: 'fail',
      message: `The A2A Agent Card is missing ${missingRequired.join(', ')}`,
      evidence: resource.url,
    };
  }
  const missingRecommended = [
    'description',
    'capabilities',
    'defaultInputModes',
    'defaultOutputModes',
  ].filter((field) => card[field] === undefined);
  return {
    status: 'pass',
    message: `A2A Agent Card "${asNonEmptyString(card.name) ?? ''}" found`,
    evidence: resource.url,
    notes:
      missingRecommended.length === 0
        ? []
        : [`A2A 1.0 fields missing: ${missingRecommended.join(', ')}`],
  };
}

function isValidSkillEntry(entry: unknown, requireCurrentFields: boolean): boolean {
  if (!isJsonObject(entry)) {
    return false;
  }
  const name = asNonEmptyString(entry.name);
  const hasDescription = asNonEmptyString(entry.description) !== null;
  if (!requireCurrentFields) {
    return name !== null && hasDescription;
  }
  return (
    name !== null &&
    name.length <= 64 &&
    SKILL_NAME_PATTERN.test(name) &&
    hasDescription &&
    (entry.type === 'skill-md' || entry.type === 'archive') &&
    asNonEmptyString(entry.url) !== null &&
    SKILL_DIGEST_PATTERN.test(asNonEmptyString(entry.digest) ?? '')
  );
}

export async function checkAgentSkills(context: AgentScanContext): Promise<CheckOutcome> {
  const paths = ['/.well-known/agent-skills/index.json', '/.well-known/skills/index.json'];
  let lastFailure: CheckOutcome = { status: 'fail', message: 'No Agent Skills index found' };
  for (const path of paths) {
    const { resource, value } = await context.fetchJson(path, JSON_ACCEPT);
    if (!resource.successful) {
      if (resource.error !== null) {
        lastFailure = describeFailure(resource, 'Agent Skills index');
      }
      continue;
    }
    if (!isJsonObject(value) || !Array.isArray(value.skills)) {
      lastFailure = {
        status: 'fail',
        message: 'The Agent Skills index has no skills array',
        evidence: resource.url,
      };
      continue;
    }
    const schema = asNonEmptyString(value.$schema);
    if (schema !== null && schema !== AGENT_SKILLS_SCHEMA) {
      lastFailure = {
        status: 'fail',
        message: `The Agent Skills index uses an unknown $schema: ${schema}`,
        evidence: resource.url,
      };
      continue;
    }
    const validSkills = value.skills.filter((entry) => isValidSkillEntry(entry, schema !== null));
    if (validSkills.length === 0) {
      lastFailure = {
        status: 'fail',
        message: 'The Agent Skills index contains no valid skill entry',
        evidence: resource.url,
      };
      continue;
    }
    return {
      status: 'pass',
      message: `Agent Skills index lists ${validSkills.length} skill(s)`,
      evidence: resource.url,
      notes: [
        ...(schema === null ? ['The index has no $schema (version 0.1.0 format)'] : []),
        ...(path === paths[0]
          ? []
          : ['The index is served at the legacy path /.well-known/skills/']),
      ],
    };
  }
  return lastFailure;
}

function registersWebMcpTools(source: string): boolean {
  return /\b(?:toolManager|modelContext)\b/.test(source) && /\bregisterTool\s*\(/.test(source);
}

export async function checkWebMcp(context: AgentScanContext): Promise<CheckOutcome> {
  const html = context.homepage.body;
  const declarativeForms = readHtmlTags(html, 'form').filter(
    (attributes) => attributes.toolname !== undefined
  );
  if (declarativeForms.length > 0) {
    return {
      status: 'pass',
      message: `${declarativeForms.length} form(s) declare WebMCP tools: ${declarativeForms
        .map((attributes) => attributes.toolname)
        .join(', ')}`,
      evidence: context.homepage.finalUrl,
    };
  }
  if (registersWebMcpTools(html)) {
    return {
      status: 'pass',
      message: 'The page source registers tools with the WebMCP API',
      evidence: context.homepage.finalUrl,
    };
  }
  const scriptUrls = readHtmlTags(html, 'script')
    .map((attributes) => attributes.src)
    .filter((source) => source !== undefined)
    .map((source) => {
      try {
        return new URL(source, context.homepage.finalUrl);
      } catch {
        return null;
      }
    })
    .filter((url) => url !== null && url.origin === context.origin.origin)
    .slice(0, MAXIMUM_INSPECTED_SCRIPTS);
  for (const scriptUrl of scriptUrls) {
    const script = await context.fetch(scriptUrl?.href ?? '/', '*/*');
    if (script.successful && registersWebMcpTools(script.body)) {
      return {
        status: 'pass',
        message: 'A script of the page registers tools with the WebMCP API',
        evidence: script.url,
      };
    }
  }
  return {
    status: 'neutral',
    message:
      'No WebMCP registration found in the page and its own scripts (detected without running a browser)',
    evidence: context.homepage.finalUrl,
  };
}

export async function checkApiCatalog(context: AgentScanContext): Promise<CheckOutcome> {
  const { resource, value } = await context.fetchJson(
    '/.well-known/api-catalog',
    'application/linkset+json, application/json'
  );
  if (!resource.successful) {
    return describeFailure(resource, 'API catalog');
  }
  const entries = isJsonObject(value)
    ? asArray(value.linkset).filter(
        (entry) => isJsonObject(entry) && asNonEmptyString(entry.anchor) !== null
      )
    : [];
  if (entries.length === 0) {
    return {
      status: 'fail',
      message: 'The API catalog has no "linkset" array with anchored entries',
      evidence: resource.url,
    };
  }
  return {
    status: 'pass',
    message: `API catalog lists ${entries.length} API(s)`,
    evidence: resource.url,
    notes: resource.contentType.includes('application/linkset+json')
      ? []
      : ['The catalog is not served as application/linkset+json'],
  };
}

function normalizeUrl(value: string): string {
  try {
    const url = new URL(value);
    return `${url.origin}${url.pathname.replace(/\/$/, '')}`;
  } catch {
    return value.replace(/\/$/, '');
  }
}

function sameOrigin(value: string, origin: URL): boolean {
  try {
    return new URL(value).origin === origin.origin;
  } catch {
    return false;
  }
}

async function loadAuthorizationServerMetadata(
  context: AgentScanContext,
  target: string
): Promise<Record<string, unknown> | null> {
  const { resource, value } = await context.fetchJson(target, JSON_ACCEPT);
  return resource.successful && isJsonObject(value) && asNonEmptyString(value.issuer) !== null
    ? value
    : null;
}

export async function checkOauthDiscovery(context: AgentScanContext): Promise<CheckOutcome> {
  const paths = [AUTHORIZATION_SERVER_PATH, '/.well-known/openid-configuration'];
  let networkFailure: CheckOutcome | null = null;
  for (const path of paths) {
    const { resource, value } = await context.fetchJson(path, JSON_ACCEPT);
    if (resource.error !== null) {
      networkFailure = describeFailure(resource, 'OAuth discovery metadata');
      continue;
    }
    const issuer = isJsonObject(value) ? asNonEmptyString(value.issuer) : null;
    if (!resource.successful || !isJsonObject(value) || issuer === null) {
      continue;
    }
    const notes: string[] = [];
    if (normalizeUrl(issuer) !== context.origin.origin) {
      notes.push(`The issuer "${issuer}" is not the origin ${context.origin.origin}`);
    }
    if (!Array.isArray(value.response_types_supported)) {
      notes.push('response_types_supported is missing');
    }
    if (!asArray(value.code_challenge_methods_supported).includes('S256')) {
      notes.push('code_challenge_methods_supported does not list S256 (PKCE)');
    }
    return {
      status: 'pass',
      message: `OAuth discovery metadata found with issuer ${issuer}`,
      evidence: resource.url,
      notes,
    };
  }
  return (
    networkFailure ?? {
      status: 'fail',
      message: 'No OAuth or OpenID Connect discovery metadata found',
    }
  );
}

async function loadProtectedResourceMetadata(
  context: AgentScanContext
): Promise<{ resource: FetchedResource; metadata: Record<string, unknown> | null }> {
  const { resource, value } = await context.fetchJson(
    '/.well-known/oauth-protected-resource',
    JSON_ACCEPT
  );
  const metadata =
    resource.successful && isJsonObject(value) && asNonEmptyString(value.resource) !== null
      ? value
      : null;
  return { resource, metadata };
}

function readAuthorizationServers(metadata: Record<string, unknown> | null): string[] {
  return asArray(metadata?.authorization_servers).filter(
    (server): server is string => asNonEmptyString(server) !== null
  );
}

export async function checkOauthProtectedResource(
  context: AgentScanContext
): Promise<CheckOutcome> {
  const { resource, metadata } = await loadProtectedResourceMetadata(context);
  if (metadata === null) {
    return resource.successful
      ? {
          status: 'fail',
          message: 'The protected resource metadata has no "resource" identifier',
          evidence: resource.url,
        }
      : describeFailure(resource, 'OAuth Protected Resource Metadata');
  }
  const resourceIdentifier = asNonEmptyString(metadata.resource) ?? '';
  if (!sameOrigin(resourceIdentifier, context.origin)) {
    return {
      status: 'fail',
      message: `The resource identifier "${resourceIdentifier}" does not match ${context.origin.origin}`,
      evidence: resource.url,
    };
  }
  return {
    status: 'pass',
    message: 'OAuth Protected Resource Metadata found',
    evidence: resource.url,
    notes:
      readAuthorizationServers(metadata).length === 0
        ? ['authorization_servers is missing or empty']
        : [],
  };
}

function buildAuthorizationServerMetadataUrl(issuer: string): string | null {
  try {
    const url = new URL(issuer);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') {
      return null;
    }
    return `${url.origin}${AUTHORIZATION_SERVER_PATH}${url.pathname.replace(/\/$/, '')}`;
  } catch {
    return null;
  }
}

export async function checkAuthMd(context: AgentScanContext): Promise<CheckOutcome> {
  const resource = await context.fetch('/auth.md', 'text/markdown, text/plain, */*');
  if (!resource.successful) {
    return describeFailure(resource, 'auth.md');
  }
  if (looksLikeHtml(resource.body, resource.contentType)) {
    return {
      status: 'fail',
      message: '/auth.md returns an HTML page instead of Markdown',
      evidence: resource.url,
    };
  }
  if (!/^#\s+.*auth\.md/im.test(resource.body)) {
    return {
      status: 'fail',
      message: 'auth.md exists but has no H1 heading that contains "auth.md"',
      evidence: resource.url,
    };
  }
  const { metadata: protectedResource } = await loadProtectedResourceMetadata(context);
  if (protectedResource === null) {
    return {
      status: 'fail',
      message: 'auth.md exists, but no OAuth Protected Resource Metadata is published',
      evidence: resource.url,
    };
  }
  const metadataTargets = [
    ...readAuthorizationServers(protectedResource)
      .map(buildAuthorizationServerMetadataUrl)
      .filter((target) => target !== null),
    AUTHORIZATION_SERVER_PATH,
  ];
  for (const target of new Set(metadataTargets)) {
    const metadata = await loadAuthorizationServerMetadata(context, target);
    const agentAuth = isJsonObject(metadata?.agent_auth) ? metadata.agent_auth : null;
    if (agentAuth === null) {
      continue;
    }
    const usesCurrentFields = asNonEmptyString(agentAuth.identity_endpoint) !== null;
    const usesLegacyFields = asNonEmptyString(agentAuth.register_uri) !== null;
    if (usesCurrentFields || usesLegacyFields) {
      return {
        status: 'pass',
        message: 'auth.md and agent_auth registration metadata found',
        evidence: resource.url,
        notes: usesCurrentFields
          ? []
          : ['agent_auth uses legacy Auth.md v0.1.0 field names such as register_uri'],
      };
    }
  }
  return {
    status: 'fail',
    message:
      'auth.md exists, but the OAuth Authorization Server metadata has no agent_auth registration methods',
    evidence: resource.url,
  };
}

function hasInterfaces(manifest: Record<string, unknown>): boolean {
  return ['agent', 'apis', 'web', 'tasks'].some((key) => manifest[key] !== undefined);
}

export async function checkPersonalAgentProtocol(context: AgentScanContext): Promise<CheckOutcome> {
  const { resource, value } = await context.fetchJson('/.well-known/poppy.json', JSON_ACCEPT);
  if (!resource.successful) {
    return describeFailure(resource, 'Personal Agent Protocol manifest');
  }
  if (!isJsonObject(value)) {
    return {
      status: 'fail',
      message: '/.well-known/poppy.json does not return a JSON object',
      evidence: resource.url,
    };
  }
  const organization = isJsonObject(value.organization) ? value.organization : {};
  const organizationDomain = asNonEmptyString(organization.domain)?.toLowerCase() ?? null;
  const servingHost = new URL(resource.finalUrl).hostname;
  const problems = [
    asNonEmptyString(organization.name) === null ? 'organization.name is missing' : null,
    organizationDomain === null
      ? 'organization.domain is missing'
      : organizationDomain === servingHost
        ? null
        : `organization.domain "${organizationDomain}" is not the serving host ${servingHost}`,
    hasInterfaces(value) ? null : 'no interface (agent, apis, web or tasks) is declared',
  ].filter((problem) => problem !== null);
  if (problems.length > 0) {
    return {
      status: 'fail',
      message: `The Personal Agent Protocol manifest is invalid: ${problems.join('; ')}`,
      evidence: resource.url,
    };
  }
  const { metadata: protectedResource } = await loadProtectedResourceMetadata(context);
  const authorizationServers = readAuthorizationServers(protectedResource);
  const declaredIssuer = isJsonObject(value.auth) ? asNonEmptyString(value.auth.issuer) : null;
  const issuer = declaredIssuer ?? authorizationServers[0] ?? null;
  if (issuer === null) {
    return {
      status: 'pass',
      message: 'Personal Agent Protocol manifest found (no sign-in declared)',
      evidence: resource.url,
    };
  }
  const metadataUrl = buildAuthorizationServerMetadataUrl(issuer);
  const metadata =
    metadataUrl === null ? null : await loadAuthorizationServerMetadata(context, metadataUrl);
  if (metadata === null) {
    return {
      status: 'unable',
      message: `The manifest is valid, but the metadata of issuer ${issuer} could not be read`,
      evidence: resource.url,
    };
  }
  const listsDomain = asArray(metadata.protected_resources).some(
    (protectedOrigin) =>
      typeof protectedOrigin === 'string' &&
      normalizeUrl(protectedOrigin) === `https://${servingHost}`
  );
  if (
    !listsDomain ||
    normalizeUrl(asNonEmptyString(metadata.issuer) ?? '') !== normalizeUrl(issuer)
  ) {
    return {
      status: 'fail',
      message: `The OAuth issuer ${issuer} does not list https://${servingHost} in protected_resources`,
      evidence: resource.url,
    };
  }
  return {
    status: 'pass',
    message: 'Personal Agent Protocol manifest found and bound to its OAuth issuer',
    evidence: resource.url,
  };
}
