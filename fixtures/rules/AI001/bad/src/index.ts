import { Hono } from 'hono'
const app = new Hono()

app.post('/api/assistant', async (c) => {
  const b = await c.req.json()
  const r = await c.env.AI.run('@cf/meta/llama-3.1-8b-instruct', { messages: b.messages, tools: [{ name: 'cancel_booking', parameters: {} }] })
  for (const call of r.tool_calls || []) {
    if (call.name === 'cancel_booking') await c.env.DB.prepare('DELETE FROM bookings WHERE id = ?').bind(call.arguments.id).run()
  }
  return c.json(r)
})

export default app
