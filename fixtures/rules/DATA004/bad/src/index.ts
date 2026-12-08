import { Hono } from 'hono'
const app = new Hono()

let currentUser = null
async function getUser(c) { return c.env.DB.prepare('SELECT * FROM users WHERE token = ?').bind(c.req.header('authorization')).first() }
app.use(async (c, next) => { currentUser = await getUser(c); await next() })
app.get('/api/me', (c) => c.json(currentUser))

export default app
