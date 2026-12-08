import { Hono } from 'hono'
import { createMiddleware } from 'hono/factory'
const app = new Hono()
const session = createMiddleware(async (c, next) => { const s = c.req.header('authorization'); if (!s) return c.json({ error: 'Unauthorized' }, 401); await next() })
app.get('/public/menu', (c) => c.json([]))
app.use('/api/*', session)
app.put('/api/profile', async (c) => { await c.env.DB.prepare('UPDATE p SET n = ?').bind(1).run(); return c.json({}) })
export default app
