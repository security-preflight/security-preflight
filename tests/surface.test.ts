// Route and guard extraction across routing styles: raw fetch handlers, router libraries, route tables, Pages
// Functions, and the fixtures in fixtures/surface/ with their expected routes.
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { MemorySource } from '../packages/core/src/project/source';
import { scan } from '../packages/core/src/engine';
import { FIXTURES, NOW, DEFAULT_WRANGLER, scanFixture } from './support/fixtures';

function routesOf(files: Record<string, string>) {
  const f = { 'wrangler.jsonc': DEFAULT_WRANGLER(Object.keys(files).find(k => k.startsWith('src/index'))!), ...files };
  return scan(new MemorySource(f, 't'), { now: NOW, config: null, only: ['NONE0'] }).routes;
}
const get = (rs: any[], m: string, p: string) => rs.find(r => r.method === m && r.path === p);

describe('raw fetch handlers', () => {
  it('reads if chains, method checks, startsWith prefixes and regex paths', () => {
    const rs = routesOf({
      'src/index.js': `export default { async fetch(request, env) {
  const { pathname } = new URL(request.url)
  if (request.method === 'GET' && pathname === '/api/a') return new Response('a')
  if (pathname.startsWith('/api/b/')) { await env.DB.prepare('DELETE FROM b').run(); return new Response('b') }
  if (/^\\/api\\/items\\/(\\d+)$/.test(pathname) && request.method === 'DELETE') { await env.DB.prepare('DELETE FROM items WHERE id = ?').bind(1).run(); return new Response('') }
  return new Response('404', { status: 404 })
} }`,
    });
    expect(get(rs, 'GET', '/api/a')).toBeTruthy();
    expect(get(rs, 'ANY', '/api/b/*')?.effects).toContain('db_write');
    expect(get(rs, 'DELETE', '/api/items/:p1')).toBeTruthy();
  });

  it('reads switch statements, combined method+path keys and early method guards', () => {
    const rs = routesOf({
      'src/index.js': `export default { async fetch(req, env) {
  const url = new URL(req.url)
  const key = \`\${req.method} \${url.pathname}\`
  switch (key) {
    case 'GET /api/x': return new Response('x')
    case 'POST /api/y': return new Response('y')
  }
  if (req.method !== 'POST') return new Response('method', { status: 405 })
  switch (url.pathname) {
    case '/v1/a':
    case '/v1/b': return new Response('ab')
  }
} }`,
    });
    expect(get(rs, 'GET', '/api/x')).toBeTruthy();
    expect(get(rs, 'POST', '/api/y')).toBeTruthy();
    expect(get(rs, 'POST', '/v1/a')).toBeTruthy();
  });

  it('follows nested dispatch functions, including sliced paths', () => {
    const rs = routesOf({
      'src/index.ts': `import { api } from './api'
export default { async fetch(request: Request, env: any) {
  const url = new URL(request.url)
  if (url.pathname.startsWith('/api/')) return api(request, env, url.pathname.slice('/api/'.length))
  return new Response('home')
} }`,
      'src/api.ts': `export async function api(req: Request, env: any, sub: string) {
  if (sub === 'users' && req.method === 'GET') return new Response('[]')
  if (sub === 'users' && req.method === 'POST') { await env.DB.prepare('INSERT INTO users (n) VALUES (?)').bind(1).run(); return new Response('ok') }
  return new Response('nf', { status: 404 })
}`,
    });
    expect(get(rs, 'GET', '/api/users')).toBeTruthy();
    expect(get(rs, 'POST', '/api/users')?.effects).toContain('db_write');
  });

  it('applies an early auth return to the routes after it, not before it', () => {
    const rs = routesOf({
      'src/index.js': `export default { async fetch(request, env) {
  const url = new URL(request.url)
  if (url.pathname === '/health') return new Response('ok')
  const token = request.headers.get('authorization')
  if (token !== 'Bearer ' + env.API_TOKEN) return new Response('unauthorized', { status: 401 })
  if (url.pathname === '/admin/purge') { await env.DB.prepare('DELETE FROM t').run(); return new Response('done') }
} }`,
    });
    expect(get(rs, 'ANY', '/health').guard.status).toBe('none_found');
    const purge = get(rs, 'ANY', '/admin/purge');
    expect(purge.guard.status).toBe('found');
    expect(purge.guard.kinds).toContain('bearer');
  });
});

describe('router libraries', () => {
  it('follows sub-routers, middleware order and factories across files', () => {
    const rs = routesOf({
      'src/index.ts': `import { Hono } from 'hono'
import users from './users'
import { makeAdmin } from './admin'
const app = new Hono()
app.get('/open', (c) => c.text('o'))
app.route('/api/users', users)
app.route('/api/admin', makeAdmin())
export default app`,
      'src/users.ts': `import { Hono } from 'hono'
import { requireUser } from './auth'
const users = new Hono()
users.get('/public', (c) => c.text('p'))
users.use('*', requireUser)
users.get('/me', (c) => c.json({}))
export default users`,
      'src/admin.ts': `import { Hono } from 'hono'
import { bearerAuth } from 'hono/bearer-auth'
export function makeAdmin() {
  const app = new Hono()
  app.use('*', bearerAuth({ token: 'x' }))
  app.delete('/users/:id', async (c) => { await c.env.DB.prepare('DELETE FROM users WHERE id = ?').bind(c.req.param('id')).run(); return c.json({}) })
  return app
}`,
      'src/auth.ts': `import { getCookie } from 'hono/cookie'
export async function requireUser(c, next) {
  const s = getCookie(c, 'session')
  if (!s) return c.json({ error: 'Unauthorized' }, 401)
  await next()
}`,
    });
    expect(get(rs, 'GET', '/open').guard.status).toBe('none_found');
    expect(get(rs, 'GET', '/api/users/public').guard.status).toBe('none_found');
    expect(get(rs, 'GET', '/api/users/me').guard.status).toBe('found');
    const del = get(rs, 'DELETE', '/api/admin/users/:id');
    expect(del.guard.status).toBe('found');
    expect(del.guard.kinds).toContain('bearer');
  });

  it('says unknown when a middleware skips its check for some paths', () => {
    const rs = routesOf({
      'src/index.ts': `import { Hono } from 'hono'
const app = new Hono()
async function gate(c, next) {
  const need = pick(c.req.path)
  if (!need) return next()
  const s = await getSession(c)
  if (!s) return c.json({ error: 'login_required' }, 401)
  await next()
}
app.use('/api/*', gate)
app.post('/api/x', async (c) => { await c.env.DB.prepare('DELETE FROM x').run(); return c.json({}) })
export default app`,
    });
    expect(get(rs, 'POST', '/api/x').guard.status).toBe('unknown');
  });

  it('does not count an ignored auth() call as a guard', () => {
    const rs = routesOf({
      'src/index.ts': `import { Hono } from 'hono'
const app = new Hono()
function auth(c) { return c.req.header('authorization') }
app.post('/api/save', async (c) => { auth(c); await c.env.DB.prepare('INSERT INTO t (a) VALUES (1)').run(); return c.json({}) })
export default app`,
    });
    expect(get(rs, 'POST', '/api/save').guard.status).toBe('none_found');
  });

  it('counts a helper that throws 401 as a guard', () => {
    const rs = routesOf({
      'src/index.ts': `import { Hono } from 'hono'
const app = new Hono()
async function requireUser(c) {
  const t = c.req.header('authorization')
  const u = t ? await c.env.DB.prepare('SELECT * FROM sessions WHERE token = ?').bind(t).first() : null
  if (!u) throw new HTTPException(401, { message: 'Unauthorized' })
  return u
}
app.post('/api/save', async (c) => { const u = await requireUser(c); await c.env.DB.prepare('INSERT INTO t (a) VALUES (?)').bind(u.id).run(); return c.json({}) })
export default app`,
    });
    const r = get(rs, 'POST', '/api/save');
    expect(r.guard.status).toBe('found');
    expect(r.guard.identity_source).toBe('verified_token');
  });
});

describe('route tables and Pages Functions', () => {
  it('reads a route table with an auth flag', () => {
    const rs = routesOf({
      'src/index.js': `import { authenticate } from './auth.js'
const ROUTES = [
  ['GET', '/api/health', false, () => new Response('ok')],
  ['POST', '/api/notes', true, async (rc) => { await rc.env.DB.prepare('INSERT INTO notes (t) VALUES (?)').bind(1).run(); return new Response('ok') }],
]
export default { async fetch(request, env) {
  const path = new URL(request.url).pathname
  for (const [method, pattern, auth, fn] of ROUTES) {
    if (request.method !== method || pattern !== path) continue
    const rc = { request, env }
    if (auth) { const denied = await authenticate(rc); if (denied) return denied }
    return fn(rc)
  }
} }`,
      'src/auth.js': `export async function authenticate(rc) { const h = rc.request.headers.get('authorization'); if (!h) return new Response('unauthorized', { status: 401 }) }`,
    });
    expect(get(rs, 'GET', '/api/health').guard.status).toBe('none_found');
    expect(get(rs, 'POST', '/api/notes').guard.status).toBe('found');
  });

  it('maps Pages Functions files to routes with _middleware guards', () => {
    const files = {
      'wrangler.jsonc': JSON.stringify({
        name: 'p',
        pages_build_output_dir: './dist',
        compatibility_date: '2026-06-01',
      }),
      'functions/api/public.ts': `export const onRequestGet = () => new Response('hi')`,
      'functions/api/admin/_middleware.ts': `export const onRequest = async (context) => {
  const ok = context.request.headers.get('cf-access-jwt-assertion') && await verifyAccess(context)
  if (!ok) return new Response('forbidden', { status: 403 })
  return context.next()
}`,
      'functions/api/admin/users/[id].ts': `export async function onRequestDelete(context) { await context.env.DB.prepare('DELETE FROM users WHERE id = ?').bind(context.params.id).run(); return new Response('ok') }`,
      'dist/index.html': '<h1>x</h1>',
    };
    const rs = scan(new MemorySource(files, 'pages'), { now: NOW, config: null, only: ['NONE0'] }).routes;
    expect(get(rs, 'GET', '/api/public').guard.status).toBe('none_found');
    const del = get(rs, 'DELETE', '/api/admin/users/:id');
    expect(del.guard.status).toBe('found');
    expect(del.guard.kinds).toContain('access_jwt');
  });
});

describe('routing-style fixtures', () => {
  const root = path.join(FIXTURES, 'surface');
  for (const style of fs.readdirSync(root)) {
    it(`finds the expected routes and guards: ${style}`, () => {
      const exp = JSON.parse(fs.readFileSync(path.join(root, style, 'expected.json'), 'utf8'));
      const { routes } = scanFixture(path.join(root, style), { only: ['NONE0'] });
      for (const e of exp.routes) {
        const r = routes.find(x => x.method === e.method && x.path === e.path);
        expect(r, `${e.method} ${e.path} in ${routes.map(x => x.method + ' ' + x.path).join(', ')}`).toBeTruthy();
        expect(r!.guard.status, `${e.method} ${e.path}`).toBe(e.guard);
      }
    });
  }
});
