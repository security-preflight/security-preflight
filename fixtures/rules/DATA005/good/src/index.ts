import { Hono } from 'hono'
const app = new Hono()

app.get('/api/products', async (c) => c.json((await c.env.DB.prepare('SELECT * FROM products ORDER BY id LIMIT 50').all()).results))

export default app
