import { Hono } from 'hono'
const app = new Hono()

app.post('/api/notify', async (c) => {
  const b = await c.req.json()
  await c.env.MAIL.send(b.message)
  return c.json({ ok: true })
})

export default app
