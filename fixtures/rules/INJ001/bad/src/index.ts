import { Hono } from 'hono'
const app = new Hono()

app.get('/api/bookings', async (c) => {
  const email = c.req.query('email')
  const rows = await c.env.DB.prepare(`SELECT * FROM bookings WHERE email = '${email}'`).all()
  return c.json(rows.results)
})

export default app
