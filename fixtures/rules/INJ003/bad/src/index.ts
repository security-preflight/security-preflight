import { Hono } from 'hono'
const app = new Hono()

app.get('/login/done', (c) => c.redirect(c.req.query('next')))

export default app
