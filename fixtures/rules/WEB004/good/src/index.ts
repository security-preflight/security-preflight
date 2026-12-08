import { Hono } from 'hono'
const app = new Hono()

const ALLOWED_TYPES = { jpg: 'image/jpeg', png: 'image/png' }
app.post('/api/upload', async (c) => {
  const form = await c.req.formData()
  const file = form.get('file')
  const ext = String(file.name).split('.').pop()
  const type = ALLOWED_TYPES[ext]
  if (!type) return c.json({ error: 'type' }, 400)
  await c.env.BUCKET.put('u/' + crypto.randomUUID(), file.stream(), { httpMetadata: { contentType: type } })
  return c.json({ ok: true })
})

export default app
