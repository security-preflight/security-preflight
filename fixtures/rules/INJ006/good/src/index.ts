import { Hono } from 'hono'
const app = new Hono()

const ALLOWED = ['name', 'phone']
app.patch('/api/me', async (c) => {
  const b = await c.req.json()
  const sets = []
  const vals = []
  for (const [k, v] of Object.entries(b)) { if (!ALLOWED.includes(k)) continue; sets.push(`${k} = ?`); vals.push(v) }
  await c.env.DB.prepare('UPDATE users SET ' + sets.join(', ') + ' WHERE id = ?').bind(...vals, 1).run()
  return c.json({ ok: true })
})

export default app
