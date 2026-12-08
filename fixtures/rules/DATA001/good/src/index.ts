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
app.delete('/api/bookings/:id', requireUser, async (c) => {
  await c.env.DB.prepare('DELETE FROM bookings WHERE id = ? AND user_id = ?').bind(c.req.param('id'), c.get('userId')).run()
  return c.json({ ok: true })
})

export default app
