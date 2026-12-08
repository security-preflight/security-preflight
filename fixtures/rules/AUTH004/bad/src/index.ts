export default { async fetch(request, env) {
  if (request.headers.get('x-api-key') !== env.API_KEY) return new Response('no', { status: 401 })
  return new Response('ok')
} }
