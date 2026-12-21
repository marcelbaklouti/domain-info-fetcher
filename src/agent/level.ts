import type {
  AgentCheck,
  AgentCheckId,
  AgentReadinessInfo,
  AgentReadinessLevel,
} from '../types.js';
import { AGENT_CHECK_DEFINITIONS, AGENT_LEVEL_NAMES } from './definitions.js';

const BASIC_CHECKS: readonly AgentCheckId[] = ['robotsTxt', 'sitemap', 'linkHeaders'];
const BOT_AWARE_CHECKS: readonly AgentCheckId[] = ['aiBotRules', 'contentSignals'];
const INTEGRATION_CHECKS: readonly AgentCheckId[] = [
  'mcpServerCard',
  'a2aAgentCard',
  'agentSkills',
  'apiCatalog',
];
const AUTH_METADATA_CHECKS: readonly AgentCheckId[] = [
  'oauthDiscovery',
  'oauthProtectedResource',
  'authMd',
];
const BASIC_CHECKS_REQUIRED = 2;
const NATIVE_GROUPS_REQUIRED = 2;

interface LevelEvaluation {
  level: AgentReadinessLevel;
  nextLevel: AgentReadinessInfo['nextLevel'];
}

function describeMissing(
  ids: readonly AgentCheckId[],
  passed: ReadonlySet<AgentCheckId>
): string[] {
  return ids
    .filter((id) => !passed.has(id))
    .map(
      (id) => `${AGENT_CHECK_DEFINITIONS[id].title}: ${AGENT_CHECK_DEFINITIONS[id].recommendation}`
    );
}

function nextLevel(
  level: AgentReadinessLevel,
  instruction: string,
  requirements: string[]
): LevelEvaluation {
  const target = (level + 1) as AgentReadinessLevel;
  return {
    level,
    nextLevel: { level: target, name: AGENT_LEVEL_NAMES[target], instruction, requirements },
  };
}

export function evaluateAgentLevel(checks: readonly AgentCheck[]): LevelEvaluation {
  const passed = new Set(
    checks.filter((check) => check.status === 'pass').map((check) => check.id)
  );
  const countPassed = (ids: readonly AgentCheckId[]): number =>
    ids.filter((id) => passed.has(id)).length;
  const basicCount = countPassed(BASIC_CHECKS);
  if (basicCount < BASIC_CHECKS_REQUIRED) {
    const missingCount = BASIC_CHECKS_REQUIRED - basicCount;
    return nextLevel(
      0,
      missingCount === 1 ? 'Add one of these' : `Add ${missingCount} of these`,
      describeMissing(BASIC_CHECKS, passed)
    );
  }
  if (countPassed(BOT_AWARE_CHECKS) < BOT_AWARE_CHECKS.length) {
    return nextLevel(1, 'Add to robots.txt', describeMissing(BOT_AWARE_CHECKS, passed));
  }
  if (!passed.has('markdownNegotiation')) {
    return nextLevel(2, 'Add', describeMissing(['markdownNegotiation'], passed));
  }
  const integrationCount = countPassed(INTEGRATION_CHECKS);
  if (integrationCount === 0) {
    return nextLevel(3, 'Publish one of these', describeMissing(INTEGRATION_CHECKS, passed));
  }
  const nativeGroups = [
    passed.has('webBotAuth'),
    integrationCount === INTEGRATION_CHECKS.length,
    countPassed(AUTH_METADATA_CHECKS) > 0,
  ];
  const fulfilledGroups = nativeGroups.filter(Boolean).length;
  if (fulfilledGroups < NATIVE_GROUPS_REQUIRED) {
    const missingGroups = NATIVE_GROUPS_REQUIRED - fulfilledGroups;
    const requirements = [
      nativeGroups[0] === true ? null : describeMissing(['webBotAuth'], passed).join(' '),
      nativeGroups[1] === true
        ? null
        : `All four integration standards. Still missing: ${INTEGRATION_CHECKS.filter(
            (id) => !passed.has(id)
          )
            .map((id) => AGENT_CHECK_DEFINITIONS[id].title)
            .join(', ')}.`,
      nativeGroups[2] === true
        ? null
        : 'Auth metadata: OAuth discovery, OAuth protected resource metadata or Auth.md.',
    ].filter((requirement) => requirement !== null);
    return nextLevel(
      4,
      missingGroups === 1 ? 'Fulfil one of these' : `Fulfil ${missingGroups} of these`,
      requirements
    );
  }
  return { level: 5, nextLevel: null };
}
