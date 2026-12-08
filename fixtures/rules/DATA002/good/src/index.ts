import { Hono } from 'hono'
const app = new Hono()

app.put('/api/files', async (c) => {
  const key = `u/${c.get('userId')}/${crypto.randomUUID()}`
  await c.env.BUCKET.put(`u/${c.get('userId')}/${crypto.randomUUID()}`, c.req.raw.body)
  return c.json({ key })
})

export default app
