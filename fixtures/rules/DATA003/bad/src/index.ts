import { Hono } from 'hono'
const app = new Hono()

app.post('/api/upload', async (c) => {
  const form = await c.req.formData()
  const file = form.get('file')
  await c.env.BUCKET.put('u/' + crypto.randomUUID(), file.stream())
  return c.json({ ok: true })
})

export default app
