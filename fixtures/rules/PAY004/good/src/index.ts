import Stripe from 'stripe'
import { Hono } from 'hono'
const app = new Hono()

app.get('/checkout/success', async (c) => {
  const stripe = new Stripe(c.env.STRIPE_SECRET_KEY)
  const s = await stripe.checkout.sessions.retrieve(c.req.query('session_id'))
  if (s.payment_status !== 'paid') return c.redirect('/pricing')
  await c.env.DB.prepare("UPDATE users SET plan = 'pro' WHERE id = ?").bind(s.client_reference_id).run()
  return c.redirect('/')
})

export default app
