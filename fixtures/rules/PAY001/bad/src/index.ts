import { Hono } from 'hono'
const app = new Hono()

app.post('/api/stripe/webhook', async (c) => {
  const event = await c.req.json()
  if (event.type === 'checkout.session.completed') {
    await c.env.DB.prepare('UPDATE orders SET paid = 1 WHERE id = ?').bind(event.data.object.id).run()
  }
  return c.text('ok')
})

export default app
