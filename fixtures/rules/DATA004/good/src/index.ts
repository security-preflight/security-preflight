import { Hono } from 'hono'
const app = new Hono()

async function getUser(c) { return c.env.DB.prepare('SELECT * FROM users WHERE token = ?').bind(c.req.header('authorization')).first() }
app.use(async (c, next) => { c.set('user', await getUser(c)); await next() })
app.get('/api/me', (c) => c.json(c.get('user')))

export default app
