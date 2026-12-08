import { Hono } from 'hono'
const app = new Hono()

app.post('/api/admin/login', async (c) => {
  const body = await c.req.json()
  if (body.username === 'admin' && body.password === 'Hotel2024!') return c.json({ ok: true })
  return c.json({ error: 'no' }, 401)
})

export default app
