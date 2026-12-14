// Post-build: make the CLI entry executable and record a content-derived build
// id. DevHarness's integrity monitor treats a new build id as an upgrade, and a
// changed file under an unchanged build id as tampering.
import { chmodSync, existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const dist = fileURLToPath(new URL('../dist/', import.meta.url));
const entry = join(dist, 'index.js');
if (existsSync(entry)) chmodSync(entry, 0o755);

const files = [];
const walk = (d) => {
  for (const n of readdirSync(d).sort()) {
    const p = join(d, n);
    if (statSync(p).isDirectory()) walk(p);
    else if (p.endsWith('.js')) files.push(p);
  }
};
walk(dist);
const h = createHash('sha256');
for (const f of files)
  h.update(relative(dist, f)).update('\0').update(readFileSync(f)).update('\0');
const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
writeFileSync(
  join(dist, 'build-info.json'),
  JSON.stringify({ version: pkg.version, buildId: h.digest('hex').slice(0, 16) }, null, 2) + '\n',
);
