import { Hono } from 'hono'
const app = new Hono()

import { verifyPassword } from './auth'
app.post('/api/admin/login', async (c) => {
  const body = await c.req.json()
  const user = await c.env.DB.prepare('SELECT * FROM admins WHERE username = ?').bind(body.username).first()
  if (user && (await verifyPassword(body.password, user.password_hash))) return c.json({ ok: true })
  return c.json({ error: 'no' }, 401)
})

export default app
