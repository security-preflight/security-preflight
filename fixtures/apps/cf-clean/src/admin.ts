import { Hono } from 'hono'
import { requireAdmin } from './auth'

const admin = new Hono<{ Bindings: any }>()

admin.use('*', requireAdmin)

admin.get('/reports/revenue', async (c) => {
  const row = await c.env.DB.prepare('SELECT SUM(total) AS revenue FROM bookings').first()
  return c.json(row)
})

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
  await c.env.DB.prepare('INSERT INTO rooms (name, price) VALUES (?, ?)').bind(String(b.name), Number(b.price)).run()
  return c.json({ ok: true })
})

export default admin
