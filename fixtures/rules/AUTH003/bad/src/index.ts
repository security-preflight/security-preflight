export default { async fetch(request, env) {
  const token = (request.headers.get('authorization') || '').slice(7)
  const payload = JSON.parse(atob(token.split('.')[1]))
  return new Response(payload.role === 'admin' ? 'admin' : 'user')
} }
