import { Hono } from 'hono'
const app = new Hono()

app.get('/login/done', (c) => {
  const next = c.req.query('next') || '/'
  return c.redirect(next.startsWith('/') && !next.startsWith('//') ? next : '/')
})

export default app
