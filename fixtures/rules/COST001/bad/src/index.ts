import { Hono } from 'hono'
const app = new Hono()

app.post('/api/chat', async (c) => {
  const b = await c.req.json()
  const r = await c.env.AI.run('@cf/meta/llama-3.1-8b-instruct', { prompt: String(b.q).slice(0, 2000), max_tokens: 256 })
  return c.json(r)
})

export default app
