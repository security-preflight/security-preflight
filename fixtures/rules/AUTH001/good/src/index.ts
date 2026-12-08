import { getCookie } from 'hono/cookie'
import { Hono } from 'hono'
const app = new Hono()

async function requireAdmin(c, next) {
  const sid = getCookie(c, 'session')
  const s = sid ? await c.env.DB.prepare('SELECT user_id, role FROM sessions JOIN users ON users.id = sessions.user_id WHERE token = ?').bind(sid).first() : null
  if (!s || s.role !== 'admin') return c.json({ error: 'Forbidden' }, 403)
  await next()
}
app.use('/api/admin/*', requireAdmin)
app.delete('/api/admin/users/:id', async (c) => {
  await c.env.DB.prepare('DELETE FROM users WHERE id = ?').bind(c.req.param('id')).run()
  return c.json({ ok: true })
})

export default app
