import { Hono } from 'hono'
const app = new Hono()

app.post('/api/id-upload', async (c) => {
  const key = 'ids/' + crypto.randomUUID()
  await c.env.BUCKET.put(key, c.req.raw.body)
  return c.json({ key })
})

export default app
