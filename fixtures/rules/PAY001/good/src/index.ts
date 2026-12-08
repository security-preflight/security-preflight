import Stripe from 'stripe'
import { Hono } from 'hono'
const app = new Hono()

app.post('/api/stripe/webhook', async (c) => {
  const stripe = new Stripe(c.env.STRIPE_SECRET_KEY)
  const event = await stripe.webhooks.constructEventAsync(await c.req.text(), c.req.header('stripe-signature'), c.env.STRIPE_WEBHOOK_SECRET, undefined, Stripe.createSubtleCryptoProvider())
  if (event.type === 'checkout.session.completed') {
    await c.env.DB.prepare('UPDATE orders SET paid = 1 WHERE id = ?').bind(event.data.object.id).run()
  }
  return c.text('ok')
})

export default app
