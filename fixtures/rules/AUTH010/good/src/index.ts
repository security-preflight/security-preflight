import { Hono } from 'hono'
const app = new Hono()

app.post('/api/login', async (c) => {
  const ip = c.req.header('cf-connecting-ip') || ''
  const { success } = await c.env.LOGIN_LIMIT.limit({ key: ip })
  if (!success) return c.json({ error: 'slow down' }, 429)
  const b = await c.req.json()
  const u = await c.env.DB.prepare('SELECT id FROM users WHERE email = ? AND pass_hash = ?').bind(b.email, b.hash).first()
  return c.json({ ok: !!u })
})

export default app
