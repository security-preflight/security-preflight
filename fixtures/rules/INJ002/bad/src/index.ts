import { Hono } from 'hono'
const app = new Hono()

app.get('/hello', (c) => c.html(`<h1>Hello ${c.req.query('name')}</h1>`))

export default app
