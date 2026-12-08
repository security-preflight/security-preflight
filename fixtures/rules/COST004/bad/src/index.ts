import { Hono } from 'hono'
const app = new Hono()

app.post('/api/summary', async (c) => {
  const b = await c.req.json()
  const r = await c.env.AI.run('@cf/meta/llama-3.1-8b-instruct', { prompt: b.text })
  return c.json(r)
})

export default app
