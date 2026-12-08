// Ship and push gate, the part with I/O: scan with the cache, dependency lookups only when a manifest or
// lockfile changed (or the last check is older than 24 h), judge the project being shipped plus repo-scope findings
// against the known findings. Runs in a worker thread so the caller can stop it at the hard deadline.
import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { PRODUCT } from '../../../core/src/product';
import { scan, loadConfig, enabledRules, type Baseline } from '../../../core/src/engine';
import { lookupDependencies } from '../../../core/src/deps/check';
import type { DepData, DepInventory } from '../../../core/src/deps/types';
import { collectInventory } from '../../../core/src/deps/manifests';
import { judgeShip } from '../../../core/src/gate/ship';
import { pass } from '../../../core/src/gate/messages';
import type { GateDecision } from '../../../core/src/gate/types';
import type { ProjectState } from '../../../core/src/gate/state';
import type { Severity } from '../../../core/src/schema/types';
import { DiskSource } from '../disk';
import { DiskDepCache, DiskScanCache } from '../cache';
import { createTransport } from '../net';

export const MAX_PROJECT_FILES = 20000;
const DEP_BUDGET_MS = 8000;
const DEP_MAX_AGE_MS = 24 * 3600_000;

export interface ShipRunInput {
  root: string;
  /** Directory the command runs in, or the directory of an explicit config file. */
  target: string;
  mode: 'ship' | 'push';
  what: string;
  failOn: Severity;
  state: ProjectState;
  /** Epoch ms of the hard deadline (the caller enforces it; this only plans within it). */
  deadline: number;
  offline: boolean;
  now: number;
  /** The first check run by `init`: the one-time notice speaks of deploys and pushes. */
  fromInit?: boolean;
}

export interface ShipRunOutput {
  decision: GateDecision;
  state: ProjectState | null;
  skipped?: string;
}

function sha1(s: string): string {
  return createHash('sha1').update(s).digest('hex');
}

const MANIFEST = /(^|\/)(package\.json|pyproject\.toml|Pipfile|requirements[^/]*\.txt|setup\.py)$/;
function manifestDirs(files: string[]): Set<string> {
  return new Set(
    files.filter(f => MANIFEST.test(f)).map(f => (f.includes('/') ? f.slice(0, f.lastIndexOf('/')) : '.')),
  );
}

/**
 * The ship gate. `lookups` runs the dependency lookups somewhere else (the main thread, while this worker scans): the
 * cold scan of a large project and the registry lookups then overlap instead of adding up.
 */
export async function runShip(
  inp: ShipRunInput,
  lookups?: (inv: DepInventory, budgetMs: number) => Promise<DepData | null>,
): Promise<ShipRunOutput> {
  const now = new Date(inp.now);
  const source = new DiskSource(inp.root, { maxFiles: MAX_PROJECT_FILES + 1 });
  if (source.list().length > MAX_PROJECT_FILES)
    return { decision: pass(inp.mode), state: null, skipped: 'tree over 20,000 files: not a project' };
  const config = loadConfig(source);
  // dependency lookups only when a manifest or lockfile changed since the last complete check, or it is a day old
  const inv = collectInventory(source);
  const depDigest = sha1(inv.manifests.map(f => f + '\u0001' + (source.readText(f) ?? '')).join('\u0002'));
  const last = inp.state.depCheck;
  const stale = !last || last.digest !== depDigest || now.getTime() - Date.parse(last.at) > DEP_MAX_AGE_MS;
  let deps: DepData | null = null;
  let depsFresh = false;
  const scanCache = process.env.SECURITY_PREFLIGHT_NO_CACHE === '1' ? null : new DiskScanCache(inp.root);
  if (stale && inv.decls.length && !inp.offline) {
    // SECURITY_PREFLIGHT_DEP_BUDGET_MS (user level) sets the lookup window; the hard deadline still stops everything
    const forced = Number(process.env.SECURITY_PREFLIGHT_DEP_BUDGET_MS);
    const budget =
      Number.isFinite(forced) && forced > 0
        ? forced
        : Math.max(0, Math.min(DEP_BUDGET_MS, inp.deadline - Date.now() - 2500));
    if (budget > 500) {
      if (lookups) {
        const pending = lookups(inv, budget);
        // warm the parse and result caches while the lookups run elsewhere
        scan(source, { config, cache: scanCache, deps: null, failOn: inp.failOn, now });
        deps = await pending;
      } else {
        const transport = createTransport();
        try {
          const cache = new DiskDepCache();
          deps = await lookupDependencies(inv, { fetch: transport.fetch, cache, budgetMs: budget, now });
          cache.flush();
        } finally {
          transport.close();
        }
      }
      depsFresh = !!deps && deps.report.status === 'complete';
    }
  } else if (stale && !inv.decls.length) depsFresh = true;
  const result = scan(source, { config, cache: scanCache, deps, failOn: inp.failOn, now });
  const all = result.all;
  // the project being shipped: the deepest project root that holds the target; a push ships every project
  const relTarget = path.relative(inp.root, inp.target).replace(/\\/g, '/') || '.';
  const holds = (r: string) => r === '.' || relTarget === r || relTarget.startsWith(r + '/');
  // dependency findings belong to the deepest folder with a manifest that holds the target; code findings to
  // the engine project they were found in, which is judged when it holds the target; repo-scope findings always
  const depUnit = [...manifestDirs(source.list())].filter(holds).sort((a, b) => b.length - a.length)[0] ?? '.';
  const inScope = (f: { project: string; scope?: string; rule?: string }) =>
    inp.mode === 'push' ||
    f.scope === 'repo' ||
    (/^DEP\d+$/.test(f.rule ?? '') ? f.project === depUnit : holds(f.project));
  let baseline = new Set<string>();
  try {
    const b = JSON.parse(fs.readFileSync(path.join(inp.root, PRODUCT.baselineFile), 'utf8')) as Baseline;
    baseline = new Set(b.findings ?? []);
  } catch {
    /* none */
  }
  let baselineText = '';
  try {
    baselineText = fs.readFileSync(path.join(inp.root, PRODUCT.baselineFile), 'utf8');
  } catch {
    /* none */
  }
  const ignores = (config?.ignore ?? []).map(i => `${i.finding ?? i.rule ?? '?'}: ${i.reason ?? ''}`);
  const out = judgeShip({
    state: inp.state,
    findings: all,
    inScope,
    failOn: inp.failOn,
    rules: enabledRules({ config }).map(r => r.id),
    depsFresh,
    baseline,
    what: inp.what,
    gate: inp.mode,
    fromInit: inp.fromInit,
    digests: {
      config: sha1(JSON.stringify(config?.ignore ?? [])),
      baseline: sha1(baselineText),
      inline: all.filter(f => f.suppressed?.source === 'inline').length,
      configIgnores: ignores,
    },
    complete: true,
    now,
  });
  if (depsFresh)
    out.state.depCheck = {
      ...(out.state.depCheck ?? { blocking: [], ids: [], at: now.toISOString() }),
      digest: depDigest,
      at: now.toISOString(),
    };
  return { decision: out.decision, state: out.state };
}
