// Records a few real registry and advisory responses into fixtures/deps/recorded.json for the DEP tests.
// The tests serve these bodies exactly; everything else comes from each fixture's registry.json world.
// Run: node scripts/record-deps.mjs   (network: registry.npmjs.org, api.osv.dev)
import { writeFileSync, mkdirSync } from 'node:fs';

const GET = [
  'https://registry.npmjs.org/left-pad/1.3.0',
  'https://registry.npmjs.org/lodash/4.17.15',
  'https://registry.npmjs.org/lodash/4.17.21',
  'https://registry.npmjs.org/esbuild/0.28.2',
  'https://api.osv.dev/v1/vulns/GHSA-c2m4-w5hm-vqjw',
  'https://api.osv.dev/v1/vulns/MAL-2023-1000',
];
const out = { recorded: new Date().toISOString().slice(0, 10), responses: {} };
// lodash 4.17.15: the advisory ids come from a live query, then each advisory's details
const q = await fetch('https://api.osv.dev/v1/query', {
  method: 'POST',
  body: JSON.stringify({ package: { name: 'lodash', ecosystem: 'npm' }, version: '4.17.15' }),
});
const ids = ((await q.json()).vulns ?? []).map(v => v.id);
out.lodash_4_17_15_ids = ids;
for (const id of ids) GET.push(`https://api.osv.dev/v1/vulns/${id}`);
for (const url of GET) {
  const r = await fetch(url, { signal: AbortSignal.timeout(20000) });
  let body = await r.text();
  // keep version documents small: drop fields the engine never reads
  if (url.startsWith('https://registry.npmjs.org/')) {
    const j = JSON.parse(body);
    body = JSON.stringify({
      name: j.name,
      version: j.version,
      description: j.description,
      deprecated: j.deprecated,
      scripts: j.scripts,
      hasInstallScript: j.hasInstallScript,
    });
  }
  out.responses[url] = { status: r.status, body };
  console.log(r.status, url, body.length);
}
mkdirSync('fixtures/deps', { recursive: true });
writeFileSync('fixtures/deps/recorded.json', JSON.stringify(out, null, 1) + '\n');
