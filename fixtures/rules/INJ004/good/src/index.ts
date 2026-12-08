import { Hono } from 'hono'
const app = new Hono()

const ALLOWED = new Set(['images.example.com'])
app.get('/api/proxy', async (c) => {
  const u = new URL(c.req.query('url'))
  if (!ALLOWED.has(u.hostname)) return c.json({ error: 'host' }, 400)
  const r = await fetch(u.toString())
  return new Response(r.body)
})

export default app
