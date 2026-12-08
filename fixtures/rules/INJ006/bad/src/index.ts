import { Hono } from 'hono'
const app = new Hono()

app.patch('/api/me', async (c) => {
  const b = await c.req.json()
  const sets = []
  const vals = []
  for (const [k, v] of Object.entries(b)) { sets.push(`${k} = ?`); vals.push(v) }
  await c.env.DB.prepare('UPDATE users SET ' + sets.join(', ') + ' WHERE id = ?').bind(...vals, 1).run()
  return c.json({ ok: true })
})

export default app
