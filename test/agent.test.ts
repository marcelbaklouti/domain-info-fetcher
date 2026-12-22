import { afterEach, describe, expect, it } from 'vitest';
import { parseLinkHeaders, readFrontMatter, readHtmlLinks } from '../src/agent/markup.js';
import {
  checkAgentReadiness,
  evaluateAiBotPolicies,
  fetchDomainInfo,
  formatReport,
  parseRobotsTxt,
  type AgentCheckId,
  type AgentReadinessInfo,
} from '../src/index.js';
import {
  createAgentReadyRoutes,
  createAgentReadyZone,
  createSiteHandler,
  ROBOTS_TXT,
  type SiteRoutes,
} from './helpers/agent-site.js';
import { startScenario, type Scenario } from './helpers/scenario.js';

let scenario: Scenario | undefined;

afterEach(async () => {
  await scenario?.close();
  scenario = undefined;
});

async function scanSite(
  routes: SiteRoutes,
  zone = createAgentReadyZone()
): Promise<AgentReadinessInfo> {
  scenario = await startScenario({ httpsHandler: createSiteHandler(routes), zone });
  return checkAgentReadiness('example.test', scenario.options);
}

function statusOf(agent: AgentReadinessInfo, id: AgentCheckId): string | undefined {
  return agent.checks.find((check) => check.id === id)?.status;
}

function withoutRoutes(paths: readonly string[]): SiteRoutes {
  const routes = createAgentReadyRoutes();
  for (const path of paths) {
    Reflect.deleteProperty(routes, path);
  }
  return routes;
}

describe('parseRobotsTxt', () => {
  const robots = parseRobotsTxt(ROBOTS_TXT);

  it('groups consecutive User-agent lines and reads directives', () => {
    expect(robots.groups.map((group) => group.userAgents)).toEqual([
      ['*'],
      ['gptbot'],
      ['oai-searchbot', 'claude-searchbot'],
    ]);
    expect(robots.sitemaps).toEqual(['{origin}/sitemap.xml']);
    expect(robots.contentSignals).toEqual([
      {
        userAgent: '*',
        directive: 'Content-Signal',
        preferences: { 'ai-train': 'no', search: 'yes', 'ai-input': 'yes' },
      },
    ]);
  });

  it('evaluates the access of AI bots with longest match precedence', () => {
    const policies = evaluateAiBotPolicies(robots);
    const find = (userAgent: string) => policies.find((policy) => policy.userAgent === userAgent);
    expect(find('GPTBot')).toMatchObject({ access: 'blocked', source: 'specific' });
    expect(find('Claude-SearchBot')).toMatchObject({ access: 'allowed', source: 'specific' });
    expect(find('ClaudeBot')).toMatchObject({ access: 'allowed', source: 'wildcard' });
    expect(
      evaluateAiBotPolicies(robots, '/private/page').find(
        (policy) => policy.userAgent === 'OAI-SearchBot'
      )?.access
    ).toBe('blocked');
  });

  it('reads Content-Usage rules and Agentmap directives', () => {
    const parsed = parseRobotsTxt(
      'User-agent: *\nContent-Usage: train-ai=n, search=y\nAgentmap: https://example.test/catalog.json\n'
    );
    expect(parsed.contentSignals[0]).toMatchObject({
      directive: 'Content-Usage',
      preferences: { 'train-ai': 'n', search: 'y' },
    });
    expect(parsed.agentmaps).toEqual(['https://example.test/catalog.json']);
  });

  it('treats a file without groups as default allow', () => {
    expect(
      evaluateAiBotPolicies(parseRobotsTxt('')).every((policy) => policy.source === 'default')
    ).toBe(true);
  });
});

describe('markup helpers', () => {
  it('parses Link headers with several values, quoted commas and multiple relations', () => {
    expect(
      parseLinkHeaders([
        '</a,b>; rel="api-catalog service-desc"; title="x, y", <https://example.test/c>; rel=describedby; type="application/json"',
      ])
    ).toEqual([
      { href: '/a,b', relations: ['api-catalog', 'service-desc'], type: null },
      { href: 'https://example.test/c', relations: ['describedby'], type: 'application/json' },
    ]);
  });

  it('reads link elements and Markdown front-matter', () => {
    expect(readHtmlLinks("<link rel='ai-catalog' href=/catalog.json>")).toEqual([
      { href: '/catalog.json', relations: ['ai-catalog'], type: null },
    ]);
    expect(readFrontMatter('---\nagent:\n  method: GET\n---\n# Title')).toBe(
      'agent:\n  method: GET'
    );
    expect(readFrontMatter('# Title')).toBeNull();
  });
});

describe('agent readiness', () => {
  it('reports level 5 with every check passing for a fully equipped commerce site', async () => {
    const agent = await scanSite(createAgentReadyRoutes());
    expect(agent.checks.filter((check) => check.status !== 'pass')).toEqual([]);
    expect(agent.checks).toHaveLength(25);
    expect(agent.level).toBe(5);
    expect(agent.levelName).toBe('Agent-Native');
    expect(agent.nextLevel).toBeNull();
    expect(agent.isCommerce).toBe(true);
    expect(agent.summary).toEqual({ pass: 25, fail: 0, neutral: 0, unable: 0 });
    expect(agent.checks.every((check) => check.recommendation === null)).toBe(true);
    expect(agent.aiBots.find((bot) => bot.userAgent === 'GPTBot')?.access).toBe('blocked');
    expect(agent.origin).toBe(`https://example.test:${scenario?.httpsServer.port ?? 0}`);
  });

  it('reports level 0 for a site that answers every path with the same page', async () => {
    scenario = await startScenario();
    const agent = await checkAgentReadiness('example.test', scenario.options);
    expect(agent.level).toBe(0);
    expect(agent.levelName).toBe('Not Ready');
    expect(agent.summary.pass).toBe(0);
    expect(agent.isCommerce).toBe(false);
    expect(statusOf(agent, 'robotsTxt')).toBe('fail');
    expect(statusOf(agent, 'webBotAuth')).toBe('neutral');
    expect(statusOf(agent, 'x402')).toBe('neutral');
    expect(statusOf(agent, 'dnsAid')).toBe('fail');
    expect(agent.nextLevel?.level).toBe(1);
    expect(agent.nextLevel?.requirements).toHaveLength(3);
    expect(agent.nextLevel?.instruction).toBe('Add 2 of these');
    expect(agent.checks.find((check) => check.id === 'robotsTxt')?.recommendation).toContain(
      'robots.txt'
    );
  });

  it('climbs the levels as standards are added', async () => {
    const basic: SiteRoutes = {
      '/': { headers: { 'content-type': 'text/html' }, body: '<html><body>shop</body></html>' },
      '/robots.txt': { headers: { 'content-type': 'text/plain' }, body: 'Sitemap: /sitemap.xml\n' },
      '/sitemap.xml': {
        headers: { 'content-type': 'application/xml' },
        body: '<sitemapindex></sitemapindex>',
      },
    };
    const levelZero = await scanSite(basic);
    expect(statusOf(levelZero, 'robotsTxt')).toBe('fail');
    expect(statusOf(levelZero, 'sitemap')).toBe('pass');
    expect(levelZero.level).toBe(0);
    await scenario?.close();

    const levelOne = await scanSite({
      ...basic,
      '/robots.txt': {
        headers: { 'content-type': 'text/plain' },
        body: 'User-agent: Googlebot\nDisallow: /admin\n',
      },
    });
    expect(statusOf(levelOne, 'robotsTxt')).toBe('pass');
    expect(statusOf(levelOne, 'aiBotRules')).toBe('fail');
    expect(levelOne.level).toBe(1);
    expect(levelOne.nextLevel?.name).toBe('Bot-Aware');
    await scenario?.close();

    const levelTwo = await scanSite({
      ...basic,
      '/robots.txt': {
        headers: { 'content-type': 'text/plain' },
        body: 'User-agent: *\nDisallow: /admin\nContent-Usage: train-ai=n\n',
      },
    });
    expect(levelTwo.level).toBe(2);
    expect(levelTwo.nextLevel?.requirements[0]).toContain('Markdown negotiation');
    await scenario?.close();

    const levelThree = await scanSite(
      withoutRoutes([
        '/.well-known/ai-catalog.json',
        '/.well-known/agent-card.json',
        '/.well-known/agent-skills/index.json',
        '/.well-known/api-catalog',
      ])
    );
    expect(statusOf(levelThree, 'mcpServerCard')).toBe('fail');
    expect(statusOf(levelThree, 'ap2')).toBe('fail');
    expect(levelThree.level).toBe(3);
    await scenario?.close();

    const levelFour = await scanSite(
      withoutRoutes([
        '/.well-known/agent-card.json',
        '/.well-known/http-message-signatures-directory',
        '/.well-known/oauth-authorization-server',
        '/.well-known/oauth-protected-resource',
      ])
    );
    expect(levelFour.level).toBe(4);
    expect(levelFour.nextLevel?.instruction).toBe('Fulfil 2 of these');
    expect(levelFour.nextLevel?.requirements).toHaveLength(3);
    expect(statusOf(levelFour, 'authMd')).toBe('fail');
    expect(statusOf(levelFour, 'personalAgentProtocol')).toBe('pass');
  });

  it('validates the content of discovery documents', async () => {
    const routes = createAgentReadyRoutes();
    const json = (value: unknown) => ({
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(value),
    });
    routes['/.well-known/agent-card.json'] = json({ name: 'Agent' });
    routes['/.well-known/agent-skills/index.json'] = json({
      $schema: 'https://example.test/unknown.json',
      skills: [{ name: 'a', description: 'b' }],
    });
    routes['/.well-known/api-catalog'] = json({ linkset: [] });
    routes['/.well-known/oauth-protected-resource'] = json({ resource: 'https://other.test' });
    routes['/.well-known/http-message-signatures-directory'] = json({
      keys: [{ kty: 'OKP', d: 'private' }],
    });
    routes['/.well-known/ai-catalog.json'] = json({
      entries: [{ identifier: 'a', type: 'b', url: 'c', data: {} }],
    });
    routes['/.well-known/ucp'] = json({ ucp: { version: '1.0' } });
    routes['/.well-known/acp.json'] = json({ protocol: { name: 'acp' } });
    routes['/.well-known/poppy.json'] = json({ organization: { name: 'X', domain: 'other.test' } });
    routes['/auth.md'] = { headers: { 'content-type': 'text/markdown' }, body: '# Login\n' };
    routes['/.well-known/search'] = {
      headers: { 'content-type': 'text/markdown' },
      body: '# Example\n',
    };
    routes['/llms.txt'] = {
      headers: { 'content-type': 'text/html' },
      body: '<!doctype html><html></html>',
    };
    const agent = await scanSite(routes);
    for (const id of [
      'a2aAgentCard',
      'agentSkills',
      'apiCatalog',
      'oauthProtectedResource',
      'ard',
      'ucp',
      'acp',
      'personalAgentProtocol',
      'authMd',
      'searchForAgents',
      'llmsTxt',
      'ap2',
    ] as const) {
      expect(statusOf(agent, id), id).toBe('fail');
    }
    expect(statusOf(agent, 'webBotAuth')).toBe('neutral');
    expect(agent.checks.find((check) => check.id === 'webBotAuth')?.message).toContain(
      'private key'
    );
    expect(statusOf(agent, 'mcpServerCard')).toBe('fail');
  });

  it('accepts legacy formats and reports them in notes', async () => {
    const routes = withoutRoutes(['/.well-known/ai-catalog.json', '/mcp/server-card']);
    routes['/.well-known/mcp.json'] = {
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ serverInfo: { name: 'legacy' } }),
    };
    Reflect.deleteProperty(routes, '/.well-known/agent-skills/index.json');
    routes['/.well-known/skills/index.json'] = {
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ skills: [{ name: 'Old Skill', description: 'x' }] }),
    };
    const agent = await scanSite(routes);
    const card = agent.checks.find((check) => check.id === 'mcpServerCard');
    expect(card?.status).toBe('pass');
    expect(card?.notes[0]).toContain('SEP-2127');
    const skills = agent.checks.find((check) => check.id === 'agentSkills');
    expect(skills?.status).toBe('pass');
    expect(skills?.notes).toHaveLength(2);
    expect(statusOf(agent, 'ard')).toBe('fail');
  });

  it('finds WebMCP registrations in scripts of the page', async () => {
    const agent = await scanSite({
      '/': {
        headers: { 'content-type': 'text/html' },
        body: '<html><head><script src="/app.js"></script><script src="https://cdn.other.test/x.js"></script></head></html>',
      },
      '/app.js': {
        headers: { 'content-type': 'text/javascript' },
        body: 'navigator.modelContext?.registerTool({name:"search"})',
      },
    });
    const webMcp = agent.checks.find((check) => check.id === 'webMcp');
    expect(webMcp?.status).toBe('pass');
    expect(webMcp?.evidence).toContain('/app.js');
  });

  it('follows redirects of the homepage to find the origin to scan', async () => {
    const routes = createAgentReadyRoutes();
    const handler = createSiteHandler(routes);
    scenario = await startScenario({
      httpsHandler: (request, response) => {
        if (request.headers.host?.startsWith('example.test') === true) {
          response.writeHead(301, {
            location: `https://www.example.test:${scenario?.httpsServer.port ?? 0}${request.url ?? '/'}`,
          });
          response.end();
          return;
        }
        handler(request, response);
      },
    });
    const agent = await checkAgentReadiness('www.example.test', scenario.options);
    expect(agent.origin).toBe(`https://www.example.test:${scenario.httpsServer.port}`);
    expect(statusOf(agent, 'robotsTxt')).toBe('pass');
  });

  it('is part of the full result without changing the security score', async () => {
    scenario = await startScenario({
      httpsHandler: createSiteHandler(withoutRoutes(['/.well-known/api-catalog'])),
      zone: createAgentReadyZone(),
    });
    const withAgent = await fetchDomainInfo('example.test', scenario.options);
    const withoutAgent = await fetchDomainInfo('example.test', {
      ...scenario.options,
      sections: ['tls', 'http', 'dns', 'email', 'registration'],
    });
    expect(withAgent.agent?.level).toBe(5);
    expect(withoutAgent.agent).toBeNull();
    expect(withAgent.score).toEqual(withoutAgent.score);
    expect(withAgent.findings.map((finding) => finding.id)).toEqual(
      withoutAgent.findings.map((finding) => finding.id)
    );
    const text = formatReport(withAgent);
    expect(text).toContain('Agent readiness');
    expect(text).toContain('5 of 5  Agent-Native');
    expect(formatReport(withAgent, 'markdown')).toContain('### Agent readiness');
    expect(formatReport(withAgent, 'csv').split('\n')[0]).toContain('agent_level');
  });

  it('reports a failed section when the homepage cannot be requested', async () => {
    await expect(
      checkAgentReadiness('example.test', {
        resolveTo: '127.0.0.1',
        ports: { https: 1 },
        retries: 0,
        timeout: 2000,
      })
    ).rejects.toMatchObject({ code: 'CONNECTION_FAILED' });
  });

  it('prints every check with its result in the detailed report', async () => {
    const agent = await scanSite(withoutRoutes(['/llms.txt']));
    const info = await fetchDomainInfo('example.test', {
      ...scenario?.options,
      sections: ['agent'],
    });
    expect(info.agent?.summary).toEqual(agent.summary);
    const text = formatReport(info);
    expect(text).not.toContain('Grade');
    expect(text).toContain('missing  llms.txt');
    expect(text).toMatch(/ok {7}robots\.txt/);
  });
});
