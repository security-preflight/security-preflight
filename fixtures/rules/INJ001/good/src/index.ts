import { Hono } from 'hono'
const app = new Hono()

const SORT = { new: 'created_at DESC', old: 'created_at ASC' }
app.get('/api/bookings', async (c) => {
  const email = c.req.query('email')
  const ids = [1, 2, 3]
  const order = SORT[c.req.query('sort')] || SORT.new
  const rows = await c.env.DB.prepare(`SELECT * FROM bookings WHERE email = ? AND id IN (${ids.map(() => '?').join(',')}) ORDER BY ${SORT.new} LIMIT 50`).bind(email, ...ids).all()
  return c.json(rows.results)
})

export default app
