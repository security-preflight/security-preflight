import { requireSession } from './auth.js'
const ROUTES = [
  ['GET', '/api/menu', false, () => new Response('[]')],
  ['POST', '/api/orders', true, async (ctx) => { await ctx.env.DB.prepare('INSERT INTO orders (a) VALUES (1)').run(); return new Response('ok') }],
]
export default { async fetch(request, env) {
  const path = new URL(request.url).pathname
  for (const [method, pattern, auth, fn] of ROUTES) {
    if (request.method !== method || pattern !== path) continue
    const ctx = { request, env }
    if (auth) { const denied = await requireSession(ctx); if (denied) return denied }
    return fn(ctx)
  }
  return new Response('nf', { status: 404 })
} }
