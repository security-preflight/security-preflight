import { Hono } from 'hono'
const app = new Hono()

const PUBLIC_BASE = 'https://pub-0123456789abcdef0123456789abcdef.r2.dev'
app.post('/api/id-upload', async (c) => {
  const key = 'ids/' + crypto.randomUUID()
  await c.env.BUCKET.put(key, c.req.raw.body)
  return c.json({ url: PUBLIC_BASE + '/' + key })
})

export default app
