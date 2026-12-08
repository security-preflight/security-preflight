import Stripe from 'stripe'
const PRICES = { basic: 1900, pro: 4900 }
import { Hono } from 'hono'
const app = new Hono()

app.post('/api/checkout', async (c) => {
  const body = await c.req.json()
  const amount = PRICES[body.plan]
  if (!amount) return c.json({ error: 'plan' }, 400)
  const stripe = new Stripe(c.env.STRIPE_SECRET_KEY)
  const session = await stripe.checkout.sessions.create({ mode: 'payment', line_items: [{ quantity: 1, price_data: { currency: 'usd', unit_amount: PRICES[body.plan], product_data: { name: 'Room' } } }] })
  return c.json({ url: session.url })
})

export default app
