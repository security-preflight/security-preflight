import { Hono } from 'hono'
const app = new Hono()

app.post('/api/summarise', async (c) => {
  const b = await c.req.json()
  const page = await (await fetch(b.url)).text()
  const r = await c.env.AI.run('@cf/meta/llama-3.1-8b-instruct', { messages: [{ role: 'user', content: page.slice(0, 8000) }], max_tokens: 400 })
  return c.json(r)
})

export default app
