// The routes of a project with guard status, identity source and exposure, and the time each step took.
//   node scripts/dev.mjs scripts/devtools/surface.ts <project> [path regex]
import { DiskSource } from '../../packages/cli/src/disk';
import { ScanContext } from '../../packages/core/src/context';
import { buildRoutes, exposureOf } from '../../packages/core/src/surface/index';
const root = process.argv[2];
const t0 = Date.now();
const src = new DiskSource(root);
const ctx = new ScanContext(src);
const t1 = Date.now();
for (const p of ctx.projects)
  console.log(
    'project',
    p.root,
    p.kind,
    'entries',
    p.entries,
    p.entryNote,
    'reachable',
    p.reachable.size,
    'public',
    p.publicDirs,
  );
const routes = buildRoutes(ctx);
const t2 = Date.now();
const filter = process.argv[3] ? new RegExp(process.argv[3]) : null;
const counts: Record<string, number> = {};
for (const r of routes) {
  counts[r.guard.status + '/' + r.guard.identity_source] =
    (counts[r.guard.status + '/' + r.guard.identity_source] || 0) + 1;
  if (filter && !filter.test(r.path)) continue;
  console.log(
    `${r.method.padEnd(6)} ${r.path.padEnd(50)} ${r.guard.status.padEnd(10)} ${r.guard.identity_source.padEnd(14)} ${exposureOf(r).padEnd(13)} ${r.file}:${r.line} [${r.effects.join(',')}] ${r.guard.evidence
      .map(e => e.note)
      .join(' | ')
      .slice(0, 120)}`,
  );
}
console.log(
  'routes',
  routes.length,
  counts,
  'files',
  src.list().length,
  'walk+ctx ms',
  t1 - t0,
  'routes ms',
  t2 - t1,
  'errors',
  ctx.errors.slice(0, 5),
);
