import { Hono } from 'hono'
const app = new Hono()

app.post('/api/save', async (c) => {
  try { await c.env.DB.prepare('INSERT INTO t (a) VALUES (?)').bind(1).run(); return c.json({ ok: true }) }
  catch (e) { console.error('save failed', e); return c.json({ error: 'Something went wrong' }, 500) }
})

export default app
