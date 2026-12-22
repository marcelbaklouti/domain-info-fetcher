import type { AiBotPolicy, AiBotPurpose, ContentSignal } from '../types.js';

export const AI_BOTS: readonly { userAgent: string; purpose: AiBotPurpose }[] = [
  { userAgent: 'OAI-SearchBot', purpose: 'search' },
  { userAgent: 'Claude-SearchBot', purpose: 'search' },
  { userAgent: 'PerplexityBot', purpose: 'search' },
  { userAgent: 'Amzn-SearchBot', purpose: 'search' },
  { userAgent: 'DuckAssistBot', purpose: 'search' },
  { userAgent: 'Meta-WebIndexer', purpose: 'search' },
  { userAgent: 'GPTBot', purpose: 'training' },
  { userAgent: 'ClaudeBot', purpose: 'training' },
  { userAgent: 'anthropic-ai', purpose: 'training' },
  { userAgent: 'Google-Extended', purpose: 'training' },
  { userAgent: 'Google-CloudVertexBot', purpose: 'training' },
  { userAgent: 'Applebot-Extended', purpose: 'training' },
  { userAgent: 'CCBot', purpose: 'training' },
  { userAgent: 'Bytespider', purpose: 'training' },
  { userAgent: 'Amazonbot', purpose: 'training' },
  { userAgent: 'Meta-ExternalAgent', purpose: 'training' },
  { userAgent: 'FacebookBot', purpose: 'training' },
  { userAgent: 'cohere-ai', purpose: 'training' },
  { userAgent: 'Diffbot', purpose: 'training' },
  { userAgent: 'Omgilibot', purpose: 'training' },
  { userAgent: 'ChatGPT-User', purpose: 'user' },
  { userAgent: 'Claude-User', purpose: 'user' },
  { userAgent: 'Claude-Web', purpose: 'user' },
  { userAgent: 'Perplexity-User', purpose: 'user' },
  { userAgent: 'Amzn-User', purpose: 'user' },
  { userAgent: 'Meta-ExternalFetcher', purpose: 'user' },
  { userAgent: 'MistralAI-User', purpose: 'user' },
];

const CONTENT_SIGNAL_KEYS = new Set(['ai-train', 'search', 'ai-input']);
const CONTENT_USAGE_KEYS = new Set(['train-ai', 'ai-use', 'search']);

export interface RobotsRule {
  directive: 'allow' | 'disallow';
  pattern: string;
}

export interface RobotsGroup {
  userAgents: string[];
  rules: RobotsRule[];
}

export interface RobotsFile {
  groups: RobotsGroup[];
  sitemaps: string[];
  agentmaps: string[];
  contentSignals: ContentSignal[];
}

function parsePreferences(value: string, allowedKeys: ReadonlySet<string>): Record<string, string> {
  const preferences: Record<string, string> = {};
  for (const part of value.split(/[,\s]+/)) {
    const separatorIndex = part.indexOf('=');
    if (separatorIndex <= 0) {
      continue;
    }
    const key = part.slice(0, separatorIndex).trim().toLowerCase();
    const preference = part
      .slice(separatorIndex + 1)
      .trim()
      .toLowerCase();
    if (allowedKeys.has(key) && preference !== '') {
      preferences[key] = preference;
    }
  }
  return preferences;
}

export function parseRobotsTxt(text: string): RobotsFile {
  const robots: RobotsFile = { groups: [], sitemaps: [], agentmaps: [], contentSignals: [] };
  let currentGroup: RobotsGroup | null = null;
  let groupAcceptsUserAgents = false;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    const separatorIndex = line.indexOf(':');
    if (separatorIndex <= 0) {
      continue;
    }
    const field = line.slice(0, separatorIndex).trim().toLowerCase();
    const value = line.slice(separatorIndex + 1).trim();
    if (field === 'user-agent') {
      if (currentGroup === null || !groupAcceptsUserAgents) {
        currentGroup = { userAgents: [], rules: [] };
        robots.groups.push(currentGroup);
        groupAcceptsUserAgents = true;
      }
      if (value !== '') {
        currentGroup.userAgents.push(value.toLowerCase());
      }
      continue;
    }
    if (field === 'sitemap') {
      if (value !== '') {
        robots.sitemaps.push(value);
      }
      continue;
    }
    if (field === 'agentmap') {
      if (value !== '') {
        robots.agentmaps.push(value);
      }
      continue;
    }
    groupAcceptsUserAgents = false;
    if (field === 'allow' || field === 'disallow') {
      currentGroup?.rules.push({ directive: field, pattern: value });
      continue;
    }
    if (field === 'content-signal' || field === 'content-usage') {
      const isContentSignal = field === 'content-signal';
      const preferences = parsePreferences(
        value,
        isContentSignal ? CONTENT_SIGNAL_KEYS : CONTENT_USAGE_KEYS
      );
      if (Object.keys(preferences).length > 0) {
        robots.contentSignals.push({
          userAgent: currentGroup?.userAgents.join(', ') ?? '*',
          directive: isContentSignal ? 'Content-Signal' : 'Content-Usage',
          preferences,
        });
      }
    }
  }
  return robots;
}

function patternMatches(pattern: string, path: string): boolean {
  const anchored = pattern.endsWith('$');
  const body = anchored ? pattern.slice(0, -1) : pattern;
  const expression = body
    .split('*')
    .map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
    .join('.*');
  return new RegExp(`^${expression}${anchored ? '$' : ''}`).test(path);
}

function evaluateRules(rules: readonly RobotsRule[], path: string): 'allowed' | 'blocked' {
  let bestMatch: RobotsRule | null = null;
  for (const rule of rules) {
    if (rule.pattern === '' || !patternMatches(rule.pattern, path)) {
      continue;
    }
    const isLonger = bestMatch === null || rule.pattern.length > bestMatch.pattern.length;
    const isEqualLengthAllow =
      bestMatch !== null &&
      rule.pattern.length === bestMatch.pattern.length &&
      rule.directive === 'allow';
    if (isLonger || isEqualLengthAllow) {
      bestMatch = rule;
    }
  }
  return bestMatch?.directive === 'disallow' ? 'blocked' : 'allowed';
}

function collectRules(robots: RobotsFile, userAgent: string): RobotsRule[] | null {
  const matchingGroups = robots.groups.filter((group) => group.userAgents.includes(userAgent));
  return matchingGroups.length === 0 ? null : matchingGroups.flatMap((group) => group.rules);
}

export function evaluateAiBotPolicies(robots: RobotsFile, path = '/'): AiBotPolicy[] {
  const wildcardRules = collectRules(robots, '*');
  return AI_BOTS.map(({ userAgent, purpose }) => {
    const specificRules = collectRules(robots, userAgent.toLowerCase());
    if (specificRules !== null) {
      return { userAgent, purpose, access: evaluateRules(specificRules, path), source: 'specific' };
    }
    if (wildcardRules !== null) {
      return { userAgent, purpose, access: evaluateRules(wildcardRules, path), source: 'wildcard' };
    }
    return { userAgent, purpose, access: 'allowed', source: 'default' };
  });
}

export function hasWildcardRules(robots: RobotsFile): boolean {
  return (collectRules(robots, '*') ?? []).length > 0;
}
