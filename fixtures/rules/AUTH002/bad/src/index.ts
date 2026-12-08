import { Hono } from 'hono'
const app = new Hono()

app.delete('/api/admin/users/:id', async (c) => {
  await c.env.DB.prepare('DELETE FROM users WHERE id = ?').bind(c.req.param('id')).run()
  return c.json({ ok: true })
})

export default app
