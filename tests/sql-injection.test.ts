// SQL injection: INJ001 confirms request input pasted into SQL; INJ007 (experimental) asks about values it cannot trace.
import { describe, it, expect } from 'vitest';
import { MemorySource } from '../packages/core/src/project/source';
import { scan } from '../packages/core/src/engine';
import { NOW, DEFAULT_WRANGLER } from './support/fixtures';

const hono = (b: string) => `import { Hono } from 'hono'
const app = new Hono()
${b}
export default app
`;
const src = (files: Record<string, string>) =>
  new MemorySource({ 'wrangler.jsonc': DEFAULT_WRANGLER('src/index.ts'), ...files }, 'sql');

describe('INJ007: values the scanner cannot trace', () => {
  const sql = (guard: string) =>
    hono(`${guard}
app.get('/api/search', async (c) => {
  const where = buildWhere(c.req.queries())
  return c.json(await c.env.DB.prepare(\`SELECT * FROM t WHERE \${where}\`).all())
})`);
  it('is needs_review on a route with no guard', () => {
    const f = scan(src({ 'src/index.ts': sql('') }), { now: NOW, config: null, only: ['INJ007'] }).all;
    expect(f.length).toBe(1);
    expect(f[0].status).toBe('needs_review');
    expect(f[0].blocking).toBeFalsy();
  });
  it('stays silent behind a guard', () => {
    const guard = `app.use('/api/*', async (c, next) => { if (!c.req.header('authorization')) return c.json({}, 401); await next() })`;
    expect(
      scan(src({ 'src/index.ts': sql(guard) }), { now: NOW, config: null, only: ['INJ001', 'INJ007'] }).all,
    ).toEqual([]);
  });
  it('traces a same-file helper that returns only constants', () => {
    const code = hono(`function orderBy(k) { if (k === 'new') return 'created DESC'; return 'name ASC' }
app.get('/api/list', async (c) => c.json(await c.env.DB.prepare(\`SELECT * FROM t ORDER BY \${orderBy(c.req.query('s'))}\`).all()))`);
    expect(scan(src({ 'src/index.ts': code }), { now: NOW, config: null, only: ['INJ001', 'INJ007'] }).all).toEqual([]);
  });
  it('still confirms request input pasted into SQL', () => {
    const code = hono(
      `app.get('/api/q', async (c) => c.json(await c.env.DB.prepare(\`SELECT * FROM t WHERE a = '\${c.req.query('a')}'\`).all()))`,
    );
    expect(scan(src({ 'src/index.ts': code }), { now: NOW, config: null, only: ['INJ001'] }).all[0].status).toBe(
      'confirmed',
    );
  });
});

describe('INJ007 is experimental and INJ001 confirms only', () => {
  it('a default scan does not report untraced values; INJ001 never reports a review', () => {
    const code = hono(`app.get('/api/search', async (c) => {
  const where = buildWhere(c.req.queries())
  return c.json(await c.env.DB.prepare(\`SELECT * FROM t WHERE \${where}\`).all())
})`);
    const all = scan(src({ 'src/index.ts': code }), { now: NOW, config: null }).all;
    expect(all.filter(f => f.rule === 'INJ007' || f.rule === 'INJ001')).toEqual([]);
    expect(
      scan(src({ 'src/index.ts': code }), { now: NOW, config: null, experimental: true }).all.filter(
        f => f.rule === 'INJ007',
      ).length,
    ).toBe(1);
  });
});
