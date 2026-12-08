import { Hono } from 'hono'
const app = new Hono()

app.get('/health', (c) => c.json({ ok: true, hasDb: !!c.env.DB }))

export default app
