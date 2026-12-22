import type { AgentCheckCategory, AgentCheckId, AgentReadinessLevel } from '../types.js';

export interface AgentCheckDefinition {
  category: AgentCheckCategory;
  title: string;
  countsTowardLevel: boolean;
  recommendation: string;
  specUrl: string;
}

export const AGENT_CHECK_DEFINITIONS: Record<AgentCheckId, AgentCheckDefinition> = {
  robotsTxt: {
    category: 'discoverability',
    title: 'robots.txt',
    countsTowardLevel: true,
    recommendation:
      'Serve /robots.txt as plain text with at least one User-agent group and Allow or Disallow rules.',
    specUrl: 'https://www.rfc-editor.org/rfc/rfc9309',
  },
  sitemap: {
    category: 'discoverability',
    title: 'Sitemap',
    countsTowardLevel: true,
    recommendation:
      'Publish /sitemap.xml with the canonical URLs and reference it with a Sitemap line in robots.txt.',
    specUrl: 'https://www.sitemaps.org/protocol.html',
  },
  linkHeaders: {
    category: 'discoverability',
    title: 'Link headers',
    countsTowardLevel: true,
    recommendation:
      'Send Link response headers on the homepage, for example: Link: </.well-known/api-catalog>; rel="api-catalog".',
    specUrl: 'https://www.rfc-editor.org/rfc/rfc8288',
  },
  dnsAid: {
    category: 'discoverability',
    title: 'DNS for AI Discovery',
    countsTowardLevel: false,
    recommendation:
      'Publish an SVCB record for the agent endpoint and point _a2a._agents or _mcp._agents at it.',
    specUrl: 'https://datatracker.ietf.org/doc/draft-mozleywilliams-dawn-dnsaid/',
  },
  markdownNegotiation: {
    category: 'contentAccessibility',
    title: 'Markdown negotiation',
    countsTowardLevel: true,
    recommendation:
      'Answer requests that send "Accept: text/markdown" with a Markdown version of the page and "Content-Type: text/markdown". Keep HTML as the default and send "Vary: Accept".',
    specUrl: 'https://developers.cloudflare.com/fundamentals/reference/markdown-for-agents/',
  },
  llmsTxt: {
    category: 'contentAccessibility',
    title: 'llms.txt',
    countsTowardLevel: false,
    recommendation:
      'Publish /llms.txt: a Markdown file with the site name as H1, a short summary and links to the most important pages.',
    specUrl: 'https://llmstxt.org/',
  },
  searchForAgents: {
    category: 'contentAccessibility',
    title: 'Search for agents',
    countsTowardLevel: false,
    recommendation:
      'Serve Markdown search results at /.well-known/search?q={query}, starting with a "# Search results" heading, and advertise the endpoint with agent: meta tags.',
    specUrl: 'https://developers.cloudflare.com/ai-search/how-to/search-for-agents/',
  },
  aiBotRules: {
    category: 'botAccessControl',
    title: 'AI bot rules',
    countsTowardLevel: true,
    recommendation:
      'Add User-agent groups for AI crawlers to robots.txt. Search crawlers (OAI-SearchBot, Claude-SearchBot, PerplexityBot) decide whether the site appears in AI answers; training crawlers (GPTBot, ClaudeBot, Google-Extended) collect training data.',
    specUrl: 'https://www.rfc-editor.org/rfc/rfc9309',
  },
  contentSignals: {
    category: 'botAccessControl',
    title: 'Content Signals',
    countsTowardLevel: true,
    recommendation:
      'Declare how content may be used in robots.txt, for example: Content-Signal: ai-train=no, search=yes, ai-input=yes.',
    specUrl: 'https://contentsignals.org/',
  },
  webBotAuth: {
    category: 'botAccessControl',
    title: 'Web Bot Auth',
    countsTowardLevel: true,
    recommendation:
      'Only for sites that send bot traffic: publish the public signing keys as JWKS at /.well-known/http-message-signatures-directory and sign outgoing requests.',
    specUrl: 'https://datatracker.ietf.org/wg/webbotauth/about/',
  },
  mcpServerCard: {
    category: 'discovery',
    title: 'MCP Server Card',
    countsTowardLevel: true,
    recommendation:
      'Serve an MCP Server Card ($schema, reverse-DNS name, version, description, remotes) and list it in /.well-known/ai-catalog.json with type application/mcp-server-card+json.',
    specUrl: 'https://modelcontextprotocol.io/seps/2127-mcp-server-cards',
  },
  a2aAgentCard: {
    category: 'discovery',
    title: 'A2A Agent Card',
    countsTowardLevel: true,
    recommendation:
      'Serve /.well-known/agent-card.json with name, description, version, supportedInterfaces, capabilities and skills.',
    specUrl: 'https://a2a-protocol.org/latest/specification/',
  },
  agentSkills: {
    category: 'discovery',
    title: 'Agent Skills',
    countsTowardLevel: true,
    recommendation:
      'Publish /.well-known/agent-skills/index.json with $schema and a skills array (name, type, description, url, digest).',
    specUrl: 'https://github.com/cloudflare/agent-skills-discovery-rfc',
  },
  webMcp: {
    category: 'discovery',
    title: 'WebMCP',
    countsTowardLevel: false,
    recommendation:
      'Register the key actions of the site with the WebMCP API or add toolname and tooldescription attributes to existing forms.',
    specUrl: 'https://webmachinelearning.github.io/webmcp/',
  },
  apiCatalog: {
    category: 'discovery',
    title: 'API catalog',
    countsTowardLevel: true,
    recommendation:
      'Serve /.well-known/api-catalog as application/linkset+json with a linkset array. Each entry needs an anchor and service-desc or service-doc links.',
    specUrl: 'https://www.rfc-editor.org/rfc/rfc9727',
  },
  oauthDiscovery: {
    category: 'discovery',
    title: 'OAuth discovery',
    countsTowardLevel: true,
    recommendation:
      'Publish /.well-known/oauth-authorization-server or /.well-known/openid-configuration with the https origin as issuer, the endpoints, response_types_supported and S256 in code_challenge_methods_supported.',
    specUrl: 'https://www.rfc-editor.org/rfc/rfc8414',
  },
  oauthProtectedResource: {
    category: 'discovery',
    title: 'OAuth protected resource',
    countsTowardLevel: true,
    recommendation:
      'Publish /.well-known/oauth-protected-resource with resource, authorization_servers and scopes_supported.',
    specUrl: 'https://www.rfc-editor.org/rfc/rfc9728',
  },
  authMd: {
    category: 'discovery',
    title: 'Auth.md',
    countsTowardLevel: true,
    recommendation:
      'Serve /auth.md with an H1 that contains "auth.md", publish protected resource metadata and add an agent_auth block with identity_endpoint to the authorization server metadata.',
    specUrl: 'https://github.com/workos/auth.md',
  },
  ard: {
    category: 'discovery',
    title: 'ARD manifest',
    countsTowardLevel: false,
    recommendation:
      'Serve /.well-known/ai-catalog.json as application/ai-catalog+json with specVersion and an entries array. Each entry needs identifier, type, displayName and exactly one of url or data.',
    specUrl: 'https://agenticresourcediscovery.org/',
  },
  personalAgentProtocol: {
    category: 'discovery',
    title: 'Personal Agent Protocol',
    countsTowardLevel: false,
    recommendation:
      'Publish /.well-known/poppy.json with protocol_version, organization (name and domain) and the interfaces the site implements.',
    specUrl: 'https://personalagentprotocol.org/docs/1.0/spec#discovery',
  },
  x402: {
    category: 'commerce',
    title: 'x402',
    countsTowardLevel: false,
    recommendation:
      'Add x402 payment middleware so that paid routes answer HTTP 402 with a PAYMENT-REQUIRED header.',
    specUrl: 'https://docs.x402.org',
  },
  mpp: {
    category: 'commerce',
    title: 'MPP',
    countsTowardLevel: false,
    recommendation:
      'Publish /openapi.json and add x-payment-info offers (intent, method, amount) to payable operations.',
    specUrl: 'https://mpp.dev',
  },
  ucp: {
    category: 'commerce',
    title: 'UCP',
    countsTowardLevel: false,
    recommendation:
      'Serve /.well-known/ucp with ucp.version (YYYY-MM-DD), ucp.services and ucp.payment_handlers.',
    specUrl: 'https://ucp.dev/specification/overview/',
  },
  acp: {
    category: 'commerce',
    title: 'ACP',
    countsTowardLevel: false,
    recommendation:
      'Serve /.well-known/acp.json with protocol (name, version, supported_versions), api_base_url, transports and capabilities.services.',
    specUrl: 'https://agenticcommerce.dev',
  },
  ap2: {
    category: 'commerce',
    title: 'AP2',
    countsTowardLevel: false,
    recommendation: 'Declare the AP2 extension in capabilities.extensions of the A2A Agent Card.',
    specUrl: 'https://ap2-protocol.org/ap2/specification/',
  },
};

export const AGENT_LEVEL_NAMES: Record<AgentReadinessLevel, string> = {
  0: 'Not Ready',
  1: 'Basic Web Presence',
  2: 'Bot-Aware',
  3: 'Agent-Readable',
  4: 'Agent-Integrated',
  5: 'Agent-Native',
};

export const AGENT_CATEGORY_TITLES: Record<AgentCheckCategory, string> = {
  discoverability: 'Discoverability',
  contentAccessibility: 'Content accessibility',
  botAccessControl: 'Bot access control',
  discovery: 'API, auth and MCP discovery',
  commerce: 'Commerce',
};
