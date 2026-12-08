import { Hono } from 'hono'
import { buildWhere } from './where'
const app = new Hono()

app.use('/api/*', async (c, next) => {
  if (!c.req.header('authorization')) return c.json({ error: 'unauthorized' }, 401)
  await next()
})

app.get('/api/search', async (c) => {
  const where = buildWhere(c.req.queries())
  return c.json(await c.env.DB.prepare(`SELECT * FROM items WHERE ${where}`).all())
})

export default app
