import { Hono } from 'hono'

const app = new Hono<{ Bindings: { DB: D1Database } }>()

async function requireUser(c: any, next: any) {
  const token = c.req.header('authorization')?.replace('Bearer ', '')
  const user = token ? await c.env.DB.prepare('SELECT * FROM sessions WHERE token = ?').bind(token).first() : null
  if (!user) return c.json({ error: 'Unauthorized' }, 401)
  c.set('user', user)
  await next()
}

app.use('/api/*', requireUser)

app.get('/api/saved', async (c) => {
  // the device id only picks which of the signed-in user's devices to show
  const device = c.req.header('x-shop-device') || ''
  const rows = await c.env.DB.prepare('SELECT * FROM saved WHERE user_id = ? AND device = ?').bind(c.get('user').id, device).all()
  return c.json(rows.results)
})

app.get('/api/catalog', async (c) => {
  const rows = await c.env.DB.prepare('SELECT * FROM items LIMIT 50').all()
  return c.json(rows.results)
})

export default app
