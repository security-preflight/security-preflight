import { Hono } from 'hono'
import { buildWhere } from './where'
const app = new Hono()

app.get('/api/search', async (c) => {
  const where = buildWhere(c.req.queries())
  return c.json(await c.env.DB.prepare(`SELECT * FROM items WHERE ${where}`).all())
})

export default app
