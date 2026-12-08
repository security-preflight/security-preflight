import { Hono } from 'hono'
const app = new Hono()

app.post('/api/cron/run', async (c) => {
  await c.env.DB.prepare('DELETE FROM logs').run()
  return c.text('ok')
})

export default app
