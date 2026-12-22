import { getServers } from 'node:dns';
import { DomainInfoError } from '../errors.js';
import { buildOrigin } from '../http-client.js';
import type { ResolvedOptions } from '../options.js';
import {
  AGENT_CHECK_IDS,
  type AgentCheck,
  type AgentCheckId,
  type AgentCheckStatus,
  type AgentReadinessInfo,
  type DomainName,
} from '../types.js';
import {
  checkAcp,
  checkAp2,
  checkMpp,
  checkUcp,
  checkX402,
  detectCommerceSignals,
} from './checks-commerce.js';
import {
  checkA2aAgentCard,
  checkAgentSkills,
  checkApiCatalog,
  checkArd,
  checkAuthMd,
  checkMcpServerCard,
  checkOauthDiscovery,
  checkOauthProtectedResource,
  checkPersonalAgentProtocol,
  checkWebMcp,
} from './checks-discovery.js';
import {
  checkAiBotRules,
  checkContentSignals,
  checkDnsAid,
  checkLinkHeaders,
  checkLlmsTxt,
  checkMarkdownNegotiation,
  checkRobotsTxt,
  checkSearchForAgents,
  checkSitemap,
  checkWebBotAuth,
  loadRobots,
} from './checks-web.js';
import {
  createResourceFetcher,
  parseJson,
  type AgentScanContext,
  type CheckOutcome,
} from './context.js';
import { AGENT_CHECK_DEFINITIONS, AGENT_LEVEL_NAMES } from './definitions.js';
import { evaluateAgentLevel } from './level.js';
import { evaluateAiBotPolicies } from './robots.js';

type CheckRunner = (context: AgentScanContext) => CheckOutcome | Promise<CheckOutcome>;

const CHECK_RUNNERS: Record<AgentCheckId, CheckRunner> = {
  robotsTxt: checkRobotsTxt,
  sitemap: checkSitemap,
  linkHeaders: checkLinkHeaders,
  dnsAid: checkDnsAid,
  markdownNegotiation: checkMarkdownNegotiation,
  llmsTxt: checkLlmsTxt,
  searchForAgents: checkSearchForAgents,
  aiBotRules: checkAiBotRules,
  contentSignals: checkContentSignals,
  webBotAuth: checkWebBotAuth,
  mcpServerCard: checkMcpServerCard,
  a2aAgentCard: checkA2aAgentCard,
  agentSkills: checkAgentSkills,
  webMcp: checkWebMcp,
  apiCatalog: checkApiCatalog,
  oauthDiscovery: checkOauthDiscovery,
  oauthProtectedResource: checkOauthProtectedResource,
  authMd: checkAuthMd,
  ard: checkArd,
  personalAgentProtocol: checkPersonalAgentProtocol,
  x402: checkX402,
  mpp: checkMpp,
  ucp: checkUcp,
  acp: checkAcp,
  ap2: checkAp2,
};

async function runCheck(id: AgentCheckId, context: AgentScanContext): Promise<AgentCheck> {
  const definition = AGENT_CHECK_DEFINITIONS[id];
  let outcome: CheckOutcome;
  try {
    outcome = await CHECK_RUNNERS[id](context);
  } catch (error) {
    if (context.options.signal?.aborted === true) {
      throw error;
    }
    outcome = {
      status: 'unable',
      message: `The check failed: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
  return {
    id,
    category: definition.category,
    title: definition.title,
    status: outcome.status,
    countsTowardLevel: definition.countsTowardLevel,
    message: outcome.message,
    evidence: outcome.evidence ?? null,
    notes: outcome.notes ?? [],
    recommendation: outcome.status === 'pass' ? null : definition.recommendation,
    specUrl: definition.specUrl,
  };
}

function applyCommerceContext(checks: AgentCheck[], isCommerce: boolean): AgentCheck[] {
  if (isCommerce) {
    return checks;
  }
  return checks.map((check) =>
    check.category === 'commerce' && check.status === 'fail'
      ? { ...check, status: 'neutral', message: `${check.message} (not a commerce site)` }
      : check
  );
}

export async function inspectAgentReadiness(
  domain: DomainName,
  options: ResolvedOptions
): Promise<AgentReadinessInfo> {
  const host = domain.ascii;
  const fetchResource = createResourceFetcher(host, options);
  const startUrl = buildOrigin('https', host, options.httpsPort);
  const homepage = await fetchResource(startUrl, 'text/html, application/xhtml+xml, */*;q=0.8');
  if (homepage.error !== null) {
    throw new DomainInfoError(
      'CONNECTION_FAILED',
      `The homepage ${startUrl.origin} could not be requested: ${homepage.error}`
    );
  }
  const origin = new URL(new URL(homepage.finalUrl).origin);
  const resolveTarget = (target: string): URL => new URL(target, origin);
  const context: AgentScanContext = {
    origin,
    host,
    domain,
    options,
    dnsServers: options.dnsServers ?? getServers(),
    homepage,
    fetch: (target, accept) => {
      let url: URL;
      try {
        url = resolveTarget(target);
      } catch {
        url = new URL('/', origin);
      }
      return fetchResource(url, accept);
    },
    fetchJson: async (target, accept = 'application/json') => {
      const resource = await context.fetch(target, accept);
      return { resource, value: resource.successful ? parseJson(resource.body) : undefined };
    },
  };
  const rawChecks = await Promise.all(AGENT_CHECK_IDS.map((id) => runCheck(id, context)));
  const commerceProtocols = rawChecks.filter(
    (check) => check.category === 'commerce' && check.status === 'pass'
  );
  const commerceSignals = [
    ...detectCommerceSignals(context),
    ...commerceProtocols.map((check) => `${check.title} protocol`),
  ];
  const isCommerce = commerceSignals.length > 0;
  const checks = applyCommerceContext(rawChecks, isCommerce);
  const summary: Record<AgentCheckStatus, number> = { pass: 0, fail: 0, neutral: 0, unable: 0 };
  for (const check of checks) {
    summary[check.status] += 1;
  }
  const robots = await loadRobots(context);
  const { level, nextLevel } = evaluateAgentLevel(checks);
  return {
    origin: origin.origin,
    level,
    levelName: AGENT_LEVEL_NAMES[level],
    checks,
    summary,
    nextLevel,
    isCommerce,
    commerceSignals,
    aiBots: robots === null ? [] : evaluateAiBotPolicies(robots),
    contentSignals: robots?.contentSignals ?? [],
  };
}
