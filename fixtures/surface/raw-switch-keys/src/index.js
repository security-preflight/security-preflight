export default { async fetch(req, env) {
  const url = new URL(req.url)
  const key = `${req.method} ${url.pathname}`
  switch (key) {
    case 'GET /api/status': return new Response('ok')
  }
  const auth = req.headers.get('authorization')
  if (auth !== 'Bearer ' + env.API_TOKEN) return new Response('unauthorized', { status: 401 })
  switch (key) {
    case 'POST /api/reindex': await env.DB.prepare('DELETE FROM idx').run(); return new Response('done')
  }
} }
