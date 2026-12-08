export default { async fetch(request, env) {
  const url = new URL(request.url)
  const path = url.pathname
  if (path === '/api/ping') return new Response('pong')
  if (path.startsWith('/api/files/') && request.method === 'PUT') { await env.BUCKET.put(path.slice(11), request.body); return new Response('ok') }
  const m = path.match(/^\/api\/notes\/(\d+)$/)
  if (m && request.method === 'DELETE') { await env.DB.prepare('DELETE FROM notes WHERE id = ?').bind(m[1]).run(); return new Response('') }
  return new Response('not found', { status: 404 })
} }
