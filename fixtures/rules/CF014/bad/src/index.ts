import { Hono } from 'hono'
const app = new Hono()

app.get('/api/bookings/find', async (c) => c.json(await c.env.DB.prepare('SELECT id FROM bookings WHERE email = ? LIMIT 5').bind(c.req.query('email')).all()))

export default app
