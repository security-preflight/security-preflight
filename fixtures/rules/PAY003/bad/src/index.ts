import Stripe from 'stripe'
import { Hono } from 'hono'
const app = new Hono()

app.post('/api/checkout', async (c) => {
  const body = await c.req.json()
  const stripe = new Stripe(c.env.STRIPE_SECRET_KEY)
  const session = await stripe.checkout.sessions.create({ mode: 'payment', line_items: [{ quantity: 1, price_data: { currency: 'usd', unit_amount: body.amount, product_data: { name: 'Room' } } }] })
  return c.json({ url: session.url })
})

export default app
