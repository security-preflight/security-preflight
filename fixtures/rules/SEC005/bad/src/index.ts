import { Hono } from 'hono'
const app = new Hono()

app.get('/debug', (c) => c.json(c.env))

export default app
