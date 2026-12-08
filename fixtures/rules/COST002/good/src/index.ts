import { Hono } from 'hono'
const app = new Hono()

async function verifyTurnstile(token, env) {
  const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: JSON.stringify({ secret: env.TURNSTILE_SECRET, response: token }) })
  return (await r.json()).success
}
app.post('/api/contact', async (c) => {
  const b = await c.req.json()
  if (!(await verifyTurnstile(b.turnstile, c.env))) return c.json({ error: 'challenge' }, 403)
  await fetch('https://api.resend.com/emails', { method: 'POST', headers: { Authorization: 'Bearer ' + c.env.RESEND_KEY }, body: JSON.stringify({ to: 'owner@example.com', subject: 'Contact', text: b.message }) })
  return c.json({ ok: true })
})

export default app
