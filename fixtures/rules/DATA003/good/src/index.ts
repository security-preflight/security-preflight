import { Hono } from 'hono'
const app = new Hono()

const ALLOWED = new Set(['image/png', 'image/jpeg'])
app.post('/api/upload', async (c) => {
  const form = await c.req.formData()
  const file = form.get('file')
  if (file.size > 5000000 || !ALLOWED.has(file.type)) return c.json({ error: 'file' }, 400)
  await c.env.BUCKET.put('u/' + crypto.randomUUID(), file.stream())
  return c.json({ ok: true })
})

export default app
