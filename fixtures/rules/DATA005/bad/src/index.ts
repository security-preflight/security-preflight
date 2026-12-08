import { Hono } from 'hono'
const app = new Hono()

app.get('/api/products', async (c) => c.json((await c.env.DB.prepare('SELECT * FROM products').all()).results))

export default app
