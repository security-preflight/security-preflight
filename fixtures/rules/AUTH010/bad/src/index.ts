import { Hono } from 'hono'
const app = new Hono()

app.post('/api/login', async (c) => {
  const b = await c.req.json()
  const u = await c.env.DB.prepare('SELECT id FROM users WHERE email = ? AND pass_hash = ?').bind(b.email, b.hash).first()
  return c.json({ ok: !!u })
})

export default app
