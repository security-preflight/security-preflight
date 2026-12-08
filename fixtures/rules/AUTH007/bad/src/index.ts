export default { async fetch(request, env) {
  const token = crypto.randomUUID()
  const headers = new Headers()
  headers.set('Set-Cookie', `session=${token}; Path=/`)
  return new Response('ok', { headers })
} }
