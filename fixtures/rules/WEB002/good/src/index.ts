import { cors } from 'hono/cors'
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
app.use('/api/*', cors({ origin: ['https://app.example.com'] }))
app.get('/api/me', requireUser, (c) => c.json({ id: c.get('userId') }))

export default app
