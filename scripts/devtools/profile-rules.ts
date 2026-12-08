// Where does a scan spend its time? Walk, model and routes, then every rule over 150 ms per project.
//   node scripts/dev.mjs scripts/devtools/profile-rules.ts <project>
import { DiskSource } from '../../packages/cli/src/disk';
import { ScanContext } from '../../packages/core/src/context';
import { buildRoutes } from '../../packages/core/src/surface/index';
import { ALL_RULES } from '../../packages/core/src/packs/index';
const root = process.argv[2];
let t = Date.now();
const src = new DiskSource(root);
console.log('walk', Date.now() - t, src.list().length);
t = Date.now();
const ctx = new ScanContext(src);
console.log('ctx+reach', Date.now() - t, 'parsed', ctx.parsedCount);
t = Date.now();
const routes = buildRoutes(ctx);
console.log('routes', Date.now() - t, routes.length);
t = Date.now();
for (const p of ctx.projects)
  for (const r of ALL_RULES) {
    const t1 = Date.now();
    if (r.pack === 'cloudflare' && !p.wrangler) continue;
    try {
      r.run(ctx, p, { routes: routes.filter(x => x.project === p.root), priorFindings: [] });
    } catch (e) {
      console.log('ERR', r.id, String(e).slice(0, 200));
    }
    const d = Date.now() - t1;
    if (d > 150) console.log('rule', r.id, p.root, d);
  }
console.log('rules total', Date.now() - t, 'parsed', ctx.parsedCount);
