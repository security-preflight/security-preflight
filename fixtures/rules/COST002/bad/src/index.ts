import { Hono } from 'hono'
const app = new Hono()

app.post('/api/contact', async (c) => {
  const b = await c.req.json()
  await fetch('https://api.resend.com/emails', { method: 'POST', headers: { Authorization: 'Bearer ' + c.env.RESEND_KEY }, body: JSON.stringify({ to: b.email, subject: 'Hi', text: b.message }) })
  return c.json({ ok: true })
})

export default app
