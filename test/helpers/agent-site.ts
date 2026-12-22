import type * as http from 'node:http';
import type { DnsZone } from './servers.js';
import { createHealthyZone, SECURE_HEADERS } from './scenario.js';

export interface SiteResponse {
  status?: number;
  headers?: Record<string, string | string[]>;
  body?: string;
}

export type SiteRoute = SiteResponse | ((request: http.IncomingMessage) => SiteResponse);

export type SiteRoutes = Record<string, SiteRoute>;

const ORIGIN_PLACEHOLDER = '{origin}';

function json(value: unknown, contentType = 'application/json'): SiteResponse {
  return { headers: { 'content-type': contentType }, body: JSON.stringify(value) };
}

export const HOMEPAGE_HTML = [
  '<!doctype html>',
  '<html><head><title>Example</title>',
  '<link rel="ai-catalog" href="/.well-known/ai-catalog.json">',
  '</head><body><h1>Example</h1>',
  '<form toolname="search" tooldescription="Search the site"><input name="q"></form>',
  '</body></html>',
].join('\n');

export const ROBOTS_TXT = [
  'User-agent: *',
  'Allow: /',
  'Content-Signal: ai-train=no, search=yes, ai-input=yes',
  '',
  'User-agent: GPTBot',
  'Disallow: /',
  '',
  'User-agent: OAI-SearchBot',
  'User-agent: Claude-SearchBot',
  'Allow: /',
  'Disallow: /private/',
  '',
  'Sitemap: {origin}/sitemap.xml',
  '',
].join('\n');

export function createAgentReadyRoutes(): SiteRoutes {
  return {
    '/': (request) =>
      (request.headers.accept ?? '').startsWith('text/markdown')
        ? {
            headers: {
              'content-type': 'text/markdown; charset=utf-8',
              vary: 'Accept',
              link: '</.well-known/api-catalog>; rel="api-catalog"',
            },
            body: '# Example\n\nWelcome.\n',
          }
        : {
            headers: {
              'content-type': 'text/html; charset=utf-8',
              vary: 'Accept',
              link: [
                '</.well-known/api-catalog>; rel="api-catalog", </docs>; rel="service-doc"',
                '</style.css>; rel="preload"; as="style"',
              ],
            },
            body: HOMEPAGE_HTML,
          },
    '/robots.txt': { headers: { 'content-type': 'text/plain' }, body: ROBOTS_TXT },
    '/sitemap.xml': {
      headers: { 'content-type': 'application/xml' },
      body: '<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>{origin}/</loc></url></urlset>',
    },
    '/llms.txt': {
      headers: { 'content-type': 'text/plain' },
      body: '# Example\n\n> Example site.\n\n- [Docs]({origin}/docs)\n',
    },
    '/.well-known/search': {
      headers: { 'content-type': 'text/markdown', 'accept-query': 'q' },
      body: '# Search results\n\n- [About]({origin}/about)\n',
    },
    '/.well-known/http-message-signatures-directory': json(
      { keys: [{ kty: 'OKP', crv: 'Ed25519', x: 'JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs' }] },
      'application/http-message-signatures-directory+json'
    ),
    '/.well-known/ai-catalog.json': json(
      {
        specVersion: '0.9',
        host: { displayName: 'Example', identifier: 'example.test' },
        entries: [
          {
            identifier: 'urn:air:example.test:tools:mcp',
            displayName: 'Example tools',
            type: 'application/mcp-server-card+json',
            url: '{origin}/mcp/server-card',
          },
        ],
      },
      'application/ai-catalog+json'
    ),
    '/mcp/server-card': json(
      {
        $schema: 'https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json',
        name: 'test.example/tools',
        version: '1.0.0',
        description: 'Example tools.',
        remotes: [{ type: 'streamable-http', url: '{origin}/mcp' }],
      },
      'application/mcp-server-card+json'
    ),
    '/.well-known/agent-card.json': json({
      name: 'Example agent',
      description: 'Answers questions about Example.',
      version: '1.0.0',
      supportedInterfaces: [
        { url: '{origin}/a2a', protocolBinding: 'JSONRPC', protocolVersion: '1.0' },
      ],
      capabilities: { extensions: [{ uri: 'https://github.com/google-agentic-commerce/ap2/v1' }] },
      defaultInputModes: ['text/plain'],
      defaultOutputModes: ['text/plain'],
      skills: [{ id: 'faq', name: 'FAQ', description: 'Answers questions', tags: ['faq'] }],
    }),
    '/.well-known/agent-skills/index.json': json({
      $schema: 'https://schemas.agentskills.io/discovery/0.2.0/schema.json',
      skills: [
        {
          name: 'order-status',
          type: 'skill-md',
          description: 'Look up an order.',
          url: '{origin}/.well-known/agent-skills/order-status/SKILL.md',
          digest: `sha256:${'ab'.repeat(32)}`,
        },
      ],
    }),
    '/.well-known/api-catalog': json(
      {
        linkset: [{ anchor: '{origin}/api', 'service-desc': [{ href: '{origin}/openapi.json' }] }],
      },
      'application/linkset+json'
    ),
    '/.well-known/oauth-authorization-server': json({
      issuer: '{origin}',
      authorization_endpoint: '{origin}/oauth/authorize',
      token_endpoint: '{origin}/oauth/token',
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      code_challenge_methods_supported: ['S256'],
      protected_resources: ['https://example.test'],
      agent_auth: { skill: '{origin}/auth.md', identity_endpoint: '{origin}/agent/identity' },
    }),
    '/.well-known/oauth-protected-resource': json({
      resource: '{origin}',
      authorization_servers: ['{origin}'],
      scopes_supported: ['read'],
    }),
    '/auth.md': {
      headers: { 'content-type': 'text/markdown' },
      body: '# Example auth.md\n\nAgents register at the identity endpoint.\n',
    },
    '/.well-known/poppy.json': json({
      protocol_version: '1.0',
      organization: { name: 'Example', domain: 'example.test' },
      web: {},
    }),
    '/api': {
      status: 402,
      headers: {
        'content-type': 'application/json',
        'payment-required': Buffer.from(
          JSON.stringify({
            x402Version: 2,
            accepts: [
              { scheme: 'exact', network: 'base', amount: '1000', asset: '0xabc', payTo: '0xdef' },
            ],
          })
        ).toString('base64'),
      },
      body: '{}',
    },
    '/openapi.json': json({
      openapi: '3.1.0',
      paths: {
        '/api/report': {
          post: {
            'x-payment-info': {
              offers: [{ intent: 'charge', method: 'stripe', amount: '500', currency: 'usd' }],
            },
          },
        },
      },
    }),
    '/.well-known/ucp': json({
      ucp: { version: '2026-08-25', services: {}, payment_handlers: {} },
    }),
    '/.well-known/acp.json': json({
      protocol: { name: 'acp', version: '2026-01-30', supported_versions: ['2026-01-30'] },
      api_base_url: '{origin}/acp',
      transports: ['rest'],
      capabilities: { services: ['checkout'] },
    }),
  };
}

export function createSiteHandler(routes: SiteRoutes): http.RequestListener {
  return (request, response) => {
    const origin = `https://${request.headers.host ?? 'example.test'}`;
    const path = new URL(request.url ?? '/', origin).pathname;
    const route = routes[path];
    const site = typeof route === 'function' ? route(request) : route;
    if (site === undefined) {
      response.writeHead(404, { ...SECURE_HEADERS, 'content-type': 'text/plain' });
      response.end('not found');
      return;
    }
    response.writeHead(site.status ?? 200, { ...SECURE_HEADERS, ...site.headers });
    response.end((site.body ?? '').replaceAll(ORIGIN_PLACEHOLDER, origin));
  };
}

export function createAgentReadyZone(): DnsZone {
  return {
    ...createHealthyZone(),
    '_mcp._agents.example.test': [
      { type: 'SVCB', priority: 0, target: 'agent.example.test', alpn: [] },
    ],
    'agent.example.test': [{ type: 'SVCB', priority: 1, target: '.', alpn: ['h2'] }],
  };
}
