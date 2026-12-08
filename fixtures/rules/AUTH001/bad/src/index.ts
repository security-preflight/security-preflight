import { Hono } from 'hono'
const app = new Hono()

async function requireAuth(c, next) {
  const userId = c.req.header('X-User-ID')
  if (!userId) return c.json({ error: 'Unauthorized' }, 401)
  c.set('userId', parseInt(userId))
  await next()
}
app.use('/api/admin/*', requireAuth)
app.delete('/api/admin/users/:id', async (c) => {
  await c.env.DB.prepare('DELETE FROM users WHERE id = ?').bind(c.req.param('id')).run()
  return c.json({ ok: true })
})

export default app
