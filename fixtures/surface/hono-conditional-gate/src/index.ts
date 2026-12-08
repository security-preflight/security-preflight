import { Hono } from 'hono'
const app = new Hono()
async function gate(c, next) {
  if (await isOpenPath(c.env, c.req.path)) return next()
  const s = await getSession(c)
  if (!s) return c.json({ error: 'login' }, 401)
  await next()
}
app.use('/api/*', gate)
app.post('/api/orders', async (c) => { await c.env.DB.prepare('INSERT INTO orders (a) VALUES (1)').run(); return c.json({}) })
export default app
