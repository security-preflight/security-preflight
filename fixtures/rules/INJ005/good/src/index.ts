import { Hono } from 'hono'
const app = new Hono()

import { execFile } from 'node:child_process'
app.post('/convert', async (c) => {
  execFile('convert', ['in.png', 'out.png'])
  return c.text('ok')
})

export default app
