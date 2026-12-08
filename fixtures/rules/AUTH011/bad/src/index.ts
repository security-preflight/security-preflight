import { Hono } from 'hono'

const app = new Hono<{ Bindings: { DB: D1Database } }>()

const deviceOf = (c: any) => c.req.header('x-shop-device') || ''

app.get('/api/saved', async (c) => {
  const device = deviceOf(c)
  const rows = await c.env.DB.prepare('SELECT * FROM saved WHERE device = ?').bind(device).all()
  return c.json(rows.results)
})

app.post('/api/saved', async (c) => {
  const body = await c.req.json()
  await c.env.DB.prepare('INSERT INTO saved (device, item) VALUES (?, ?)').bind(body.deviceId, body.item).run()
  return c.json({ ok: true })
})

export default app
