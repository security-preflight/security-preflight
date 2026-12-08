import { Hono } from 'hono'
const app = new Hono()

import { verifyPbkdf2 } from './crypto'
app.post('/api/login', async (c) => {
  const body = await c.req.json()
  const row = await c.env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(body.email).first()
  if (!row || !(await verifyPbkdf2(body.password, row.password_hash))) return c.json({ error: 'bad login' }, 401)
  return c.json({ ok: true })
})

export default app
