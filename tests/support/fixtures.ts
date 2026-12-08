import * as fs from 'node:fs';
import * as path from 'node:path';
import { MemorySource } from '../../packages/core/src/project/source';
import { scan, type ScanOptions } from '../../packages/core/src/engine';
import { expandFakes } from './fake';

export const ROOT = path.resolve(typeof __dirname !== 'undefined' ? __dirname : '.', '../..');
export const FIXTURES = path.join(ROOT, 'fixtures');
export const NOW = new Date('2026-12-08T12:00:00Z');

export const DEFAULT_WRANGLER = (main: string) =>
  JSON.stringify(
    {
      name: 'fixture',
      main,
      compatibility_date: '2026-06-01',
      d1_databases: [{ binding: 'DB', database_name: 'app', database_id: '00000000-0000-0000-0000-000000000001' }],
      kv_namespaces: [{ binding: 'KV', id: 'kv-fixture' }],
      r2_buckets: [{ binding: 'BUCKET', bucket_name: 'files' }],
      ai: { binding: 'AI' },
    },
    null,
    2,
  );

function readDir(dir: string, base = dir, out: Record<string, string> = {}): Record<string, string> {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) readDir(p, base, out);
    else out[path.relative(base, p).replace(/\\/g, '/')] = fs.readFileSync(p, 'utf8');
  }
  return out;
}

export interface Loaded {
  source: MemorySource;
  secrets: string[];
  files: Record<string, string>;
}

/** Load a fixture directory into memory. Adds a default wrangler.jsonc when the fixture has none and has src/. */
export function loadFixture(
  dir: string,
  opts: { tracked?: Set<string> | null; noDefaultConfig?: boolean } = {},
): Loaded {
  const raw = readDir(dir);
  const secrets: string[] = [];
  const files: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw))
    files[k.replace(/^_dot_/, '.').replace(/\/_dot_/g, '/.')] = expandFakes(v, secrets);
  const hasCfg = Object.keys(files).some(f => /^wrangler\.(toml|json|jsonc)$/.test(f));
  if (!hasCfg && !opts.noDefaultConfig && !files['.no-wrangler']) {
    const main = ['src/index.ts', 'src/index.js', 'src/worker.js'].find(m => files[m]);
    if (main) files['wrangler.jsonc'] = DEFAULT_WRANGLER(main);
  }
  delete files['.no-wrangler'];
  delete files['registry.json'];
  return { source: new MemorySource(files, path.basename(dir), opts.tracked ?? null), secrets, files };
}

/** Dependency data for a fixture, from its registry.json world (no network). */
export async function fixtureDeps(dir: string, source: MemorySource) {
  const { fakeRegistry, worldOf } = await import('./registry');
  const { checkDependencies } = await import('../../packages/core/src/deps/check');
  const reg = fakeRegistry(worldOf(dir));
  return {
    deps: await checkDependencies(source, { fetch: reg.fetch, cache: null, budgetMs: 5000, now: NOW }),
    calls: reg.calls,
  };
}

export async function scanFixtureWithDeps(dir: string, opts: ScanOptions = {}) {
  const l = loadFixture(dir);
  const { deps, calls } = await fixtureDeps(dir, l.source);
  return { ...scan(l.source, { now: NOW, config: null, ...opts, deps }), loaded: l, deps, calls };
}

export function scanFixture(dir: string, opts: ScanOptions = {}) {
  const l = loadFixture(dir);
  return { ...scan(l.source, { now: NOW, config: null, ...opts }), loaded: l };
}
