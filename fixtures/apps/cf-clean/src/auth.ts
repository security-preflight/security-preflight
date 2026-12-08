import { getCookie } from 'hono/cookie'

/** The caller must hold a session issued at login; the user id comes from the server-side session. */
export async function requireUser(c: any, next: any) {
  const token = getCookie(c, 'session')
  if (!token) return c.json({ error: 'Unauthorized' }, 401)
  const userId = await c.env.SESSIONS.get(`session:${token}`)
  if (!userId) return c.json({ error: 'Unauthorized' }, 401)
  c.set('userId', userId)
  await next()
}

/** Admins: a valid session whose user has the admin role in the database. */
export async function requireAdmin(c: any, next: any) {
  const token = getCookie(c, 'session')
  const userId = token ? await c.env.SESSIONS.get(`session:${token}`) : null
  const user = userId ? await c.env.DB.prepare('SELECT role FROM users WHERE id = ?').bind(userId).first() : null
  if (!user || user.role !== 'admin') return c.json({ error: 'Forbidden' }, 403)
  c.set('userId', userId)
  await next()
}

/** Per-IP limit with the Workers rate limiting binding. */
export async function rateLimit(c: any, next: any) {
  const ip = c.req.header('cf-connecting-ip') || 'unknown'
  const { success } = await c.env.LIMITER.limit({ key: ip })
  if (!success) return c.json({ error: 'Too many requests' }, 429)
  await next()
}
