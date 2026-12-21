import { chmod, writeFile } from 'node:fs/promises';

const distributionDirectory = new URL('../dist/', import.meta.url);

await writeFile(
  new URL('cjs/package.json', distributionDirectory),
  `${JSON.stringify({ type: 'commonjs' }, null, 2)}\n`
);
await writeFile(
  new URL('esm/package.json', distributionDirectory),
  `${JSON.stringify({ type: 'module' }, null, 2)}\n`
);
await chmod(new URL('esm/cli.js', distributionDirectory), 0o755);
