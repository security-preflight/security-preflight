import { Hono } from 'hono'
const app = new Hono()

app.get('/checkout/success', async (c) => {
  await c.env.DB.prepare("UPDATE users SET plan = 'pro' WHERE id = ?").bind(c.req.query('uid')).run()
  return c.redirect('/')
})

export default app
