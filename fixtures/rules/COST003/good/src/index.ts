import { getCookie } from 'hono/cookie'
import { Hono } from 'hono'
const app = new Hono()

async function requireAdmin(c, next) {
  const sid = getCookie(c, 'session')
  const s = sid ? await c.env.DB.prepare('SELECT user_id, role FROM sessions JOIN users ON users.id = sessions.user_id WHERE token = ?').bind(sid).first() : null
  if (!s || s.role !== 'admin') return c.json({ error: 'Forbidden' }, 403)
  await next()
}
app.post('/api/scrape', requireAdmin, async (c) => {
  const r = await fetch('https://api.apify.com/v2/acts/someone~scraper/runs', { method: 'POST', headers: { Authorization: 'Bearer ' + c.env.APIFY_TOKEN } })
  return c.json(await r.json())
})

export default app
