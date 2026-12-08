import { Hono } from 'hono'
const app = new Hono()

import { exec } from 'node:child_process'
app.post('/convert', async (c) => {
  const b = await c.req.json()
  exec(`convert ${b.file} out.png`)
  return c.text('ok')
})

export default app
