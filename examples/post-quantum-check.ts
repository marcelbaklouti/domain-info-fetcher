import { checkPostQuantum, listRuntimePostQuantumGroups } from '../src/index.js';

const domain = process.argv[2] ?? 'example.com';

console.log(
  `Groups this Node.js version can test: ${listRuntimePostQuantumGroups().join(', ') || 'none'}`
);

const assessment = await checkPostQuantum(domain);

console.log(`Status: ${assessment.status}`);
console.log(assessment.summary);

for (const notice of assessment.notices) {
  console.log(`\n[${notice.severity}] ${notice.title}`);
  console.log(notice.detail);
  for (const step of notice.migration) {
    console.log(`  - ${step}`);
  }
}

console.log(`\nMigration guide: ${assessment.migrationGuideUrl}`);
