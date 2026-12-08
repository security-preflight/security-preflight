// Code patterns that must not be reported: each case is a small synthetic version of a pattern common in real projects.
import { describe, it, expect } from 'vitest';
import { MemorySource } from '../packages/core/src/project/source';
import { scan } from '../packages/core/src/engine';
import { NOW, DEFAULT_WRANGLER } from './support/fixtures';

function rules(files: Record<string, string>, only?: string[]) {
  const f = { 'wrangler.jsonc': DEFAULT_WRANGLER('src/index.ts'), ...files };
  return scan(new MemorySource(f, 'r'), { now: NOW, config: null, only }).all.map(x => x.rule);
}
const hono = (b: string) => `import { Hono } from 'hono'\nconst app = new Hono()\n${b}\nexport default app\n`;

describe('false positives', () => {
  it('a PEM header in a placeholder is not a private key', () => {
    expect(
      rules(
        {
          'src/index.ts': 'export default {}',
          'public/a.html': '<textarea placeholder="-----BEGIN PRIVATE KEY-----\n…">',
        },
        ['SEC001', 'SEC003'],
      ),
    ).toEqual([]);
  });
  it('a lock token is not a security token', () => {
    expect(
      rules(
        {
          'src/index.ts': `async function acquireLock(env) { const token = Date.now() + '.' + Math.random(); await env.KV.put('lock', token, { expirationTtl: 60 }) }\nexport default { scheduled(e, env) { return acquireLock(env) } }`,
        },
        ['AUTH006'],
      ),
    ).toEqual([]);
  });
  it('lookups in constant tables and numeric coercion are not SQL injection', () => {
    expect(
      rules(
        {
          'src/index.ts': hono(`app.get('/x', async (c) => {
  const sort = { new: 'a.created DESC', old: 'a.created ASC' }[c.req.query('sort') || 'new'] || 'a.created DESC'
  const limit = Math.min(Number(c.req.query('limit') ?? 40), 80)
  const like = String(c.req.query('like') || '').split(',')
  const pri = like.length ? \`(\${like.map(() => 'slug LIKE ?').join(' OR ')}) DESC,\` : ''
  return c.json(await c.env.DB.prepare(\`SELECT * FROM a ORDER BY \${pri} \${sort} LIMIT \${limit}\`).bind(...like).all())
})`),
        },
        ['INJ001'],
      ),
    ).toEqual([]);
  });
  it('a shared secret header is a key check, not an identity claim', () => {
    expect(
      rules(
        {
          'src/index.ts': hono(`app.post('/admin/run', async (c) => {
  if (c.req.header('x-admin-password') !== c.env.ADMIN_PASSWORD) return c.json({ error: 'no' }, 401)
  await c.env.DB.prepare('DELETE FROM logs').run()
  return c.json({ ok: true })
})`),
        },
        ['AUTH001', 'AUTH002'],
      ),
    ).toEqual([]);
  });
  it('middleware wrapped in createMiddleware() is resolved', () => {
    const r = scan(
      new MemorySource(
        {
          'wrangler.jsonc': DEFAULT_WRANGLER('src/index.ts'),
          'src/index.ts': hono(`import { createMiddleware } from 'hono/factory'
const requireAuth = createMiddleware(async (c, next) => { const t = c.req.header('authorization'); if (!t) return c.json({ error: 'Unauthorized' }, 401); await next() })
app.use('/api/*', requireAuth)
app.post('/api/x', async (c) => { await c.env.DB.prepare('DELETE FROM x').run(); return c.json({}) })`),
        },
        'r',
      ),
      { now: NOW, config: null },
    ).routes;
    expect(r.find(x => x.path === '/api/x')!.guard.status).toBe('found');
  });
  it('redirects to our own origin are not open redirects', () => {
    expect(
      rules(
        {
          'src/index.ts':
            hono(`app.get('/p/:id', (c) => c.redirect(new URL(c.req.url).origin + '/place/' + c.req.param('id')))
app.get('/q', (c) => c.redirect('/menu?id=' + c.req.query('id')))`),
        },
        ['INJ003'],
      ),
    ).toEqual([]);
  });
  it('a query wrapper whose SQL is a parameter, and numbered placeholders, are not SQL injection', () => {
    expect(
      rules(
        {
          'src/db.ts': `export async function all(db, sql, ...params) { return (await db.prepare(sql).bind(...params).all()).results }`,
          'src/index.ts': hono(`import { all } from './db'
app.get('/api/a', async (c) => c.json(await all(c.env.DB, 'SELECT * FROM a WHERE id = ?', c.req.query('id'))))
app.get('/api/b', async (c) => { const keys = (c.req.query('k') || '').split(','); return c.json(await c.env.DB.prepare(\`SELECT * FROM b WHERE id = ?1 AND k IN (\${keys.map((_, i) => \`?\${i + 2}\`).join(', ')})\`).bind(1, ...keys).all()) })`),
        },
        ['INJ001'],
      ),
    ).toEqual([]);
  });
  it('a device id sent to a login route is not an identity claim', () => {
    expect(
      rules(
        {
          'src/index.ts': hono(
            `app.post('/api/auth/login', async (c) => { const b = await c.req.json(); const u = await c.env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(b.email).first(); await c.env.DB.prepare('INSERT INTO logins (u, d) VALUES (?, ?)').bind(u.id, b.device_id).run(); return c.json({}) })`,
          ),
        },
        ['AUTH011'],
      ),
    ).toEqual([]);
  });
  it('an admin route that only serves a page or redirects is not reported', () => {
    expect(rules({ 'src/index.ts': hono(`app.get('/admin', (c) => c.redirect('/studio/'))`) }, ['AUTH002'])).toEqual(
      [],
    );
  });
});
