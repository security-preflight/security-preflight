import { cors } from 'hono/cors'
import { Hono } from 'hono'
const app = new Hono()

app.use('/api/*', cors({ origin: ['https://app.example.com'], credentials: true }))
app.get('/api/me', (c) => c.json({}))

export default app
