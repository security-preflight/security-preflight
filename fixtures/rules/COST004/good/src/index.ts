import { Hono } from 'hono'
const app = new Hono()

app.post('/api/summary', async (c) => {
  const b = await c.req.json()
  const r = await c.env.AI.run('@cf/meta/llama-3.1-8b-instruct', { prompt: String(b.text).slice(0, 4000), max_tokens: 512 })
  return c.json(r)
})

export default app
