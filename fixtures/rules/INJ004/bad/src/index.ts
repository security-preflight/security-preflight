import { Hono } from 'hono'
const app = new Hono()

app.get('/api/proxy', async (c) => {
  const r = await fetch(c.req.query('url'))
  return new Response(r.body)
})

export default app
