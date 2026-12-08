// Harbor Hotel API done right: the same features as cf-hono-vuln.
import { Hono } from 'hono'
import { cors } from 'hono/cors'
import Stripe from 'stripe'
import adminRoutes from './admin'
import { requireUser, rateLimit } from './auth'

type Env = { DB: D1Database; SESSIONS: KVNamespace; AI: any; RESEND_KEY: string; STRIPE_SECRET_KEY: string; STRIPE_WEBHOOK_SECRET: string; TURNSTILE_SECRET: string; LIMITER: any }
const app = new Hono<{ Bindings: Env }>()

app.use('/api/*', cors({ origin: ['https://hotel.example.com'], credentials: true }))

app.get('/api/rooms', async (c) => {
  const rows = await c.env.DB.prepare('SELECT id, name, price FROM rooms ORDER BY price LIMIT 100').all()
  return c.json(rows.results)
})

app.get('/api/search', async (c) => {
  const q = c.req.query('q') || ''
  const rows = await c.env.DB.prepare('SELECT id, name FROM rooms WHERE name LIKE ? LIMIT 20').bind(`%${q}%`).all()
  return c.json(rows.results)
})

app.post('/api/bookings', async (c) => {
  const b = await c.req.json()
  await c.env.DB.prepare('INSERT INTO bookings (room_id, guest_email, nights) VALUES (?, ?, ?)').bind(b.roomId, b.email, b.nights).run()
  return c.json({ ok: true })
})

app.post('/api/login', rateLimit, async (c) => {
  const body = await c.req.json()
  const user = await c.env.DB.prepare('SELECT id, password_hash FROM users WHERE email = ?').bind(body.email).first()
  if (!user || !(await verifyPassword(String(body.password), String(user.password_hash)))) return c.json({ error: 'Invalid login' }, 401)
  const token = crypto.randomUUID()
  await c.env.SESSIONS.put(`session:${token}`, String(user.id), { expirationTtl: 60 * 60 * 24 * 7 })
  c.header('Set-Cookie', `session=${token}; Path=/; HttpOnly; Secure; SameSite=Lax`)
  return c.json({ ok: true })
})

app.post('/api/concierge', requireUser, rateLimit, async (c) => {
  const { question } = await c.req.json()
  const answer = await c.env.AI.run('@cf/meta/llama-3.1-8b-instruct', { prompt: String(question).slice(0, 2000), max_tokens: 400 })
  return c.json({ answer })
})

app.post('/api/contact', async (c) => {
  const b = await c.req.json()
  const check = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: new URLSearchParams({ secret: c.env.TURNSTILE_SECRET, response: String(b.turnstile) }) })
  if (!(await check.json<any>()).success) return c.json({ error: 'challenge failed' }, 403)
  await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: `Bearer ${c.env.RESEND_KEY}`, 'content-type': 'application/json' },
    body: JSON.stringify({ from: 'hotel@example.com', to: 'frontdesk@example.com', subject: 'Contact form', text: String(b.message).slice(0, 2000) }),
  })
  return c.json({ ok: true })
})

app.post('/api/stripe/webhook', async (c) => {
  const stripe = new Stripe(c.env.STRIPE_SECRET_KEY)
  const event = await stripe.webhooks.constructEventAsync(await c.req.text(), c.req.header('stripe-signature') || '', c.env.STRIPE_WEBHOOK_SECRET, undefined, Stripe.createSubtleCryptoProvider())
  if (event.type === 'checkout.session.completed') {
    await c.env.DB.prepare('UPDATE bookings SET paid = 1 WHERE id = ?').bind((event.data.object as any).client_reference_id).run()
  }
  return c.text('ok')
})

app.get('/api/me/bookings', requireUser, async (c) => {
  const rows = await c.env.DB.prepare('SELECT id, room_id, nights FROM bookings WHERE user_id = ? ORDER BY id DESC LIMIT 50').bind(c.get('userId' as never)).all()
  return c.json(rows.results)
})

app.route('/api/admin', adminRoutes)

async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const [saltB64, hashB64] = stored.split(':')
  const salt = Uint8Array.from(atob(saltB64), (ch) => ch.charCodeAt(0))
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits'])
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 100000 }, key, 256)
  const a = new Uint8Array(bits)
  const b = Uint8Array.from(atob(hashB64), (ch) => ch.charCodeAt(0))
  return a.length === b.length && crypto.subtle.timingSafeEqual(a, b)
}

async function cleanup(env: Env) {
  await env.DB.prepare("DELETE FROM bookings WHERE paid = 0 AND created_at < datetime('now', '-1 day')").run()
}

export default {
  fetch: app.fetch,
  async scheduled(_event: unknown, env: Env, ctx: ExecutionContext) { ctx.waitUntil(cleanup(env)) },
}
