import { Hono } from 'hono'

const admin = new Hono<{ Bindings: any }>()

// "Auth": the admin page sends the logged-in user's id in a header.
async function requireAuth(c: any, next: any) {
  const userId = c.req.header('X-User-ID')
  if (!userId) return c.json({ error: 'Unauthorized' }, 401)
  c.set('userId', parseInt(userId))
  await next()
}

// Reports were added before the middleware line, so they are open.
admin.get('/reports/revenue', async (c) => {
  const rows = await c.env.DB.prepare('SELECT SUM(total) AS revenue FROM bookings').first()
  return c.json(rows)
})

admin.delete('/reports/cache', async (c) => {
  await c.env.SESSIONS.delete('reports')
  return c.json({ ok: true })
})

admin.use('*', requireAuth)

admin.get('/bookings', async (c) => {
  const rows = await c.env.DB.prepare('SELECT * FROM bookings ORDER BY id DESC LIMIT 200').all()
  return c.json(rows.results)
})

admin.delete('/bookings/:id', async (c) => {
  await c.env.DB.prepare('DELETE FROM bookings WHERE id = ?').bind(c.req.param('id')).run()
  return c.json({ ok: true })
})

admin.post('/rooms', async (c) => {
  const b = await c.req.json()
  await c.env.DB.prepare('INSERT INTO rooms (name, price) VALUES (?, ?)').bind(b.name, b.price).run()
  return c.json({ ok: true })
})

export default admin
