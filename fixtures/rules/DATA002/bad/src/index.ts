import { Hono } from 'hono'
const app = new Hono()

app.put('/api/files/:key', async (c) => {
  await c.env.BUCKET.put(c.req.param('key'), c.req.raw.body)
  return c.json({ ok: true })
})

export default app
