import { Hono } from 'hono'
const app = new Hono()

app.post('/api/summarise', async (c) => {
  const b = await c.req.json()
  const page = await (await fetch(b.url)).text()
  const r = await c.env.AI.run('@cf/meta/llama-3.1-8b-instruct', { messages: [{ role: 'user', content: page }], tools: [{ name: 'send_email', parameters: {} }] })
  return c.json(r)
})

export default app
