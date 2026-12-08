import { getCookie } from 'hono/cookie'
import { Hono } from 'hono'
const app = new Hono()

async function requireUser(c, next) {
  const sid = getCookie(c, 'session')
  if (!sid) return c.json({ error: 'Unauthorized' }, 401)
  const s = await c.env.DB.prepare('SELECT user_id FROM sessions WHERE token = ?').bind(sid).first()
  if (!s) return c.json({ error: 'Unauthorized' }, 401)
  c.set('userId', s.user_id)
  await next()
}
app.post('/api/chat', requireUser, async (c) => {
  const b = await c.req.json()
  const r = await c.env.AI.run('@cf/meta/llama-3.1-8b-instruct', { prompt: String(b.q).slice(0, 2000), max_tokens: 256 })
  return c.json(r)
})

export default app
