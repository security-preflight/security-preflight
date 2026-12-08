import { Hono } from 'hono'
const app = new Hono()

app.post('/api/scrape', async (c) => {
  const r = await fetch('https://api.apify.com/v2/acts/someone~scraper/runs', { method: 'POST', headers: { Authorization: 'Bearer ' + c.env.APIFY_TOKEN } })
  return c.json(await r.json())
})

export default app
