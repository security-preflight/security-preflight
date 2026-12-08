// Harbor Hotel API: a synthetic app written the way AI tools often write it, with known problems.
import { Hono } from 'hono'
import { cors } from 'hono/cors'
import adminRoutes from './admin'
import { OPENAI_FALLBACK_KEY } from './config'

type Env = { DB: D1Database; SESSIONS: KVNamespace; PHOTOS: R2Bucket; AI: any; RESEND_KEY: string; STRIPE_SECRET_KEY: string }
const app = new Hono<{ Bindings: Env }>()

app.use('/api/*', cors({ origin: (origin) => origin, credentials: true }))

app.get('/api/rooms', async (c) => {
  const rows = await c.env.DB.prepare('SELECT id, name, price FROM rooms ORDER BY price LIMIT 100').all()
  return c.json(rows.results)
})

app.get('/api/search', async (c) => {
  const q = c.req.query('q') || ''
  const rows = await c.env.DB.prepare(`SELECT id, name FROM rooms WHERE name LIKE '%${q}%' LIMIT 20`).all()
  return c.json(rows.results)
})

app.post('/api/bookings', async (c) => {
  const b = await c.req.json()
  await c.env.DB.prepare('INSERT INTO bookings (room_id, guest_email, nights) VALUES (?, ?, ?)').bind(b.roomId, b.email, b.nights).run()
  return c.json({ ok: true })
})

app.post('/api/login', async (c) => {
  const body = await c.req.json()
  if (body.username === 'admin' && body.password === 'Harbor2026!') {
    const token = Math.random().toString(36).slice(2)
    await c.env.SESSIONS.put(`session:${token}`, 'admin')
    return c.json({ token })
  }
  return c.json({ error: 'Invalid login' }, 401)
})

app.post('/api/concierge', async (c) => {
  const { question } = await c.req.json()
  const answer = await c.env.AI.run('@cf/meta/llama-3.1-8b-instruct', { prompt: question })
  return c.json({ answer, key: OPENAI_FALLBACK_KEY ? 'set' : 'unset' })
})

app.post('/api/contact', async (c) => {
  const b = await c.req.json()
  await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: `Bearer ${c.env.RESEND_KEY}`, 'content-type': 'application/json' },
    body: JSON.stringify({ from: 'hotel@example.com', to: b.email, subject: 'Thanks', text: b.message }),
  })
  return c.json({ ok: true })
})

app.post('/api/stripe/webhook', async (c) => {
  const event = await c.req.json()
  if (event.type === 'checkout.session.completed') {
    await c.env.DB.prepare('UPDATE bookings SET paid = 1 WHERE id = ?').bind(event.data.object.client_reference_id).run()
  }
  return c.text('ok')
})

app.post('/api/cron/cleanup', async (c) => {
  await c.env.DB.prepare("DELETE FROM bookings WHERE paid = 0 AND created_at < datetime('now', '-1 day')").run()
  return c.text('cleaned')
})

app.route('/api/admin', adminRoutes)

export default app
