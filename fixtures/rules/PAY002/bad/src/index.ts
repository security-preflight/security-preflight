import Stripe from 'stripe'
import { Hono } from 'hono'
const app = new Hono()

app.post('/api/stripe/webhook', async (c) => {
  const stripe = new Stripe(c.env.STRIPE_SECRET_KEY)
  const event = stripe.webhooks.constructEvent(await c.req.text(), c.req.header('stripe-signature'), c.env.STRIPE_WEBHOOK_SECRET)
  return c.json({ received: event.type })
})

export default app
