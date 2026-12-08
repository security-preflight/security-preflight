// The scan cache: warm and partial scans match cold ones, no secret is cached, the model codec, the disk cache.
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { MemorySource } from '../packages/core/src/project/source';
import { scan } from '../packages/core/src/engine';
import { MemoryCache } from '../packages/core/src/cache';
import { packModel, unpackModel } from '../packages/core/src/code/codec';
import { buildModel } from '../packages/core/src/code/parse';
import { DiskScanCache, pruneCache } from '../packages/cli/src/cache';
import { FIXTURES, NOW, DEFAULT_WRANGLER, loadFixture } from './support/fixtures';
import { FAKE } from './support/fake';

const sha1 = (s: string) => createHash('sha1').update(s).digest('hex');
const hono = (b: string) => `import { Hono } from 'hono'
const app = new Hono()
${b}
export default app
`;
const src = (files: Record<string, string>) =>
  new MemorySource({ 'wrangler.jsonc': DEFAULT_WRANGLER('src/index.ts'), ...files }, 'cache');

describe('scan cache', () => {
  const app = path.join(FIXTURES, 'apps', 'cf-hono-vuln');
  const strip = (r: any) =>
    r.findings.map((f: any) => [
      f.id,
      f.rule,
      f.status,
      f.severity,
      f.location.startLine,
      f.occurrences,
      f.code_hash,
      f.blocking ?? false,
    ]);
  it('a warm scan gives the same report as a cold one', () => {
    const cache = new MemoryCache(sha1);
    const l = loadFixture(app);
    const cold = scan(l.source, { now: NOW, config: null, cache }).report;
    const warm = scan(l.source, { now: NOW, config: null, cache }).report;
    expect(cold.stats!.cache).toBe('cold');
    expect(warm.stats!.cache).toBe('warm');
    expect(strip(warm)).toEqual(strip(cold));
    expect(warm.surface).toEqual(cold.surface);
    const plain = scan(l.source, { now: NOW, config: null }).report;
    expect(strip(plain)).toEqual(strip(cold));
  });
  it('after an edit, unchanged files come from the cache and the result matches a cold scan', () => {
    const cache = new MemoryCache(sha1);
    const l = loadFixture(app);
    scan(l.source, { now: NOW, config: null, cache });
    const files = {
      ...l.files,
      'src/index.ts': l.files['src/index.ts'] + '\napp.get("/api/extra", (c) => c.text("x"))\n',
    };
    const partial = scan(new MemorySource(files, l.source.label), { now: NOW, config: null, cache }).report;
    const cold = scan(new MemorySource(files, l.source.label), { now: NOW, config: null }).report;
    expect(partial.stats!.cache).toBe('partial');
    expect(strip(partial)).toEqual(strip(cold));
  });
  it('the cache never holds a secret value, and files holding one are not cached as models', () => {
    const cache = new MemoryCache(sha1);
    const secret = FAKE.stripe_live();
    scan(src({ 'src/index.ts': hono(`const KEY = '${secret}'\napp.get('/x', (c) => c.text(KEY))`) }), {
      now: NOW,
      config: null,
      cache,
    });
    const dump = JSON.stringify([...cache.facts.values(), ...[...cache.results.values()].map(r => r.value)]);
    expect(dump.includes(secret)).toBe(false);
    expect(dump.includes(secret.slice(8, 24))).toBe(false);
  });
  it('does not leak between projects: same content, different context', () => {
    const cache = new MemoryCache(sha1);
    const key = FAKE.openai();
    const body = `export const k = '${key}'\n`;
    const a = scan(
      new MemorySource(
        {
          'wrangler.jsonc': JSON.stringify({ name: 'a', main: 'src/index.ts', assets: { directory: './public' } }),
          'src/index.ts': 'export default {}',
          'public/app.js': body,
        },
        'proj-a',
      ),
      { now: NOW, config: null, cache },
    ).all;
    const b = scan(
      new MemorySource(
        {
          'wrangler.jsonc': JSON.stringify({ name: 'b', main: 'src/index.ts' }),
          'src/index.ts': 'export default {}',
          'lib/app.js': body,
        },
        'proj-b',
      ),
      { now: NOW, config: null, cache },
    ).all;
    expect(a.some(f => f.rule === 'SEC003')).toBe(true);
    expect(b.some(f => f.rule === 'SEC003')).toBe(false);
    expect(b.some(f => f.rule === 'SEC001')).toBe(true);
  });
  it('the model codec round-trips exactly', () => {
    const t = fs.readFileSync(path.join(app, 'src', 'index.ts'), 'utf8');
    const m = buildModel('src/index.ts', t);
    const back = unpackModel(packModel(m, t), 'src/index.ts', t)!;
    const plain = (x: any) =>
      JSON.parse(JSON.stringify({ ...x, ast: null, functions: x.functions.map((f: any) => ({ ...f, node: null })) }));
    expect(plain(back)).toEqual(plain(m));
    expect(packModel(m, t).length).toBeLessThan(JSON.stringify(plain(m)).length);
  });
  it('the disk cache stores atomically and prunes past its cap', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sp-cache-'));
    const prev = process.env.SECURITY_PREFLIGHT_CACHE_DIR;
    process.env.SECURITY_PREFLIGHT_CACHE_DIR = dir;
    try {
      const c1 = new DiskScanCache('/some/root', dir);
      c1.setFact('model', 'abc.ts', 'packed-model');
      c1.setFact('secrets', 'd1', { f: [] });
      c1.setResult('s', 'key1', { x: 1 });
      c1.flush();
      const c2 = new DiskScanCache('/some/root', dir);
      expect(c2.getFact('model', 'abc.ts')).toBe('packed-model');
      expect(c2.getFact('secrets', 'd1')).toEqual({ f: [] });
      expect(c2.getResult('s', 'key1')).toEqual({ x: 1 });
      expect(c2.getResult('s', 'other')).toBeUndefined();
      expect(new DiskScanCache('/another/root', dir).getResult('s', 'key1')).toBeUndefined();
      for (let i = 0; i < 30; i++) c2.setFact('model', `f${i}.ts`, 'x'.repeat(10000));
      const r = pruneCache(dir, 100_000);
      expect(r.bytes).toBeLessThanOrEqual(100_000);
      expect(r.removed).toBeGreaterThan(0);
    } finally {
      if (prev === undefined) delete process.env.SECURITY_PREFLIGHT_CACHE_DIR;
      else process.env.SECURITY_PREFLIGHT_CACHE_DIR = prev;
    }
  });
});
