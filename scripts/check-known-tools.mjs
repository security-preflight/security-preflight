// Checks each name flagged in packages/core/src/deps/data/known-tools.json on its registry:
// does it exist, and which usernames publish it (no emails). Review the output by hand before changing the list.
import { readFileSync } from 'node:fs';
const data = JSON.parse(readFileSync('packages/core/src/deps/data/known-tools.json', 'utf8'));
for (const t of data.tools)
  for (const eco of t.notOn) {
    try {
      if (eco === 'npm') {
        const r = await fetch(`https://registry.npmjs.org/${t.name}/latest`, { signal: AbortSignal.timeout(15000) });
        const j = r.ok ? await r.json() : null;
        console.log(
          `npm  ${t.name.padEnd(15)} ${r.status} ${j ? (j.maintainers ?? []).map(m => m.name).join(',') + ' | ' + String(j.description ?? '').slice(0, 70) : ''}`,
        );
      } else {
        const r = await fetch(`https://pypi.org/pypi/${t.name}/json`, { signal: AbortSignal.timeout(15000) });
        const j = r.ok ? await r.json() : null;
        console.log(
          `pypi ${t.name.padEnd(15)} ${r.status} ${j ? (j.ownership?.roles ?? []).map(x => x.user).join(',') + ' | ' + String(j.info?.summary ?? '').slice(0, 70) : ''}`,
        );
      }
    } catch (e) {
      console.log(`${eco} ${t.name} error ${e.message}`);
    }
  }
