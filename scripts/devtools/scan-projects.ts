// Scan several local projects in one run, read-only, to compare results across real code (false positives, timing).
//   node scripts/dev.mjs scripts/devtools/scan-projects.ts [--out <dir>] [--no-network] <project> [<project> …]
// Writes one JSON report per project (with the full route list and the packages that are not ok) and summary.json to
// the output folder (default: a new folder in the OS temp folder). Dependency lookups use the scan's 8 s budget and the
// usual caches; set SECURITY_PREFLIGHT_CACHE_DIR to keep them out of your own cache.
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { DiskSource } from '../../packages/cli/src/disk';
import { DiskDepCache } from '../../packages/cli/src/cache';
import { nodeFetch, closeNetwork } from '../../packages/cli/src/net';
import { scan } from '../../packages/core/src/engine';
import { checkDependencies } from '../../packages/core/src/deps/check';
import { judgeDecl, verdictFor } from '../../packages/core/src/deps/judge';
import { toSurfaceEntry } from '../../packages/core/src/surface/index';

const argv = process.argv.slice(2);
const offline = argv.includes('--no-network');
const outIdx = argv.indexOf('--out');
const outDir =
  outIdx >= 0 ? path.resolve(argv[outIdx + 1]) : fs.mkdtempSync(path.join(os.tmpdir(), 'sp-scan-projects-'));
const roots = argv.filter((a, i) => !a.startsWith('--') && i !== outIdx + 1);
if (!roots.length) {
  console.error(
    'usage: node scripts/dev.mjs scripts/devtools/scan-projects.ts [--out <dir>] [--no-network] <project> [<project> …]',
  );
  process.exit(2);
}
fs.mkdirSync(outDir, { recursive: true });

const summary: any[] = [];
for (const r of roots) {
  const root = path.resolve(r);
  const t0 = Date.now();
  const src = new DiskSource(root);
  const cache = new DiskDepCache();
  const deps = await checkDependencies(src, {
    fetch: offline ? null : nodeFetch,
    cache,
    budgetMs: 8000,
    offlineNote: offline ? '--no-network' : undefined,
  });
  cache.flush();
  const depMs = Date.now() - t0;
  const res = scan(src, { surfaceFull: true, deps });
  const ms = Date.now() - t0;
  // packages that are not ok, for triage (names and versions only)
  const packages: any[] = [];
  const seen = new Set<string>();
  for (const d of deps.inventory.decls) {
    const hits = judgeDecl(d, deps, new Date());
    const v = verdictFor(hits, true);
    const k = `${d.ecosystem}:${d.name}@${d.version ?? ''}:${d.file}`;
    if (v === 'ok' || seen.has(k)) continue;
    seen.add(k);
    packages.push({
      ecosystem: d.ecosystem,
      name: d.name,
      version: d.version,
      spec: d.spec,
      direct: d.direct,
      dev: d.dev,
      file: d.file,
      verdict: v,
      hits: hits.map(h => ({
        rule: h.rule,
        status: h.status,
        severity: h.severity,
        title: h.title,
        reason: h.reason,
        closest: h.closest,
      })),
    });
  }
  const name = path.basename(root) || 'root';
  fs.writeFileSync(
    path.join(outDir, `${name}.json`),
    JSON.stringify({ ...res.report, routes_full: res.routes.map(toSurfaceEntry), dep_packages: packages }, null, 2),
  );
  const s = res.report.summary;
  const byRule: Record<string, { confirmed: number; review: number }> = {};
  for (const f of res.report.findings) {
    if (f.suppressed) continue;
    const b = (byRule[f.rule] ??= { confirmed: 0, review: 0 });
    if (f.status === 'confirmed') b.confirmed++;
    else b.review++;
  }
  const dr = res.report.dependencies;
  summary.push({
    root: name,
    ms,
    depMs,
    files: res.report.stats?.files,
    parsed: res.report.stats?.parsed,
    verdict: res.report.verdict,
    summary: s,
    routes: res.report.surface.entries,
    public: res.report.surface.public,
    unknown: res.report.surface.unknown,
    projects: res.report.projects.map(p => p.root),
    deployed: res.report.projects.filter(p => p.deployed_config).map(p => p.deployed_config),
    byRule,
    errors: res.report.errors?.length ?? 0,
    deps: dr,
  });
  console.log(
    `${name.padEnd(28)} ${String(ms).padStart(6)}ms deps=${String(depMs).padStart(5)}ms ${res.report.verdict.padEnd(6)} C${s.critical} H${s.high} M${s.medium} L${s.low} review=${s.needs_review} blocking=${s.blocking_review} routes=${res.report.surface.entries} | deps ${dr?.status} packages=${dr?.packages} direct=${dr?.direct} block=${dr?.block} caution=${dr?.caution}${dr?.note ? ' (' + dr.note.slice(0, 90) + ')' : ''}`,
  );
}
fs.writeFileSync(path.join(outDir, 'summary.json'), JSON.stringify(summary, null, 2));
console.log(`reports in ${outDir}`);
closeNetwork(); // idle keep-alive sockets must not hold the process open
