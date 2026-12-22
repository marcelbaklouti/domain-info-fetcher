import { checkAgentReadiness } from '../src/index.js';

const domain = process.argv[2] ?? 'example.com';
const agent = await checkAgentReadiness(domain);

console.log(`${agent.origin}: level ${String(agent.level)} of 5 (${agent.levelName})`);

for (const check of agent.checks) {
  console.log(`${check.status.padEnd(8)}${check.title}: ${check.message}`);
}

const blockedSearchCrawlers = agent.aiBots.filter(
  (bot) => bot.purpose === 'search' && bot.access === 'blocked'
);
if (blockedSearchCrawlers.length > 0) {
  console.log(
    `Blocked AI search crawlers: ${blockedSearchCrawlers.map((bot) => bot.userAgent).join(', ')}`
  );
}

if (agent.nextLevel !== null) {
  console.log(`\nNext level: ${agent.nextLevel.name}. ${agent.nextLevel.instruction}:`);
  for (const requirement of agent.nextLevel.requirements) {
    console.log(`  - ${requirement}`);
  }
}
