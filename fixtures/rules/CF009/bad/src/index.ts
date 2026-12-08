export default { async fetch(request, env) {
  const ip = request.headers.get('x-forwarded-for') || ''
  const { success } = await env.LIMIT.limit({ key: ip })
  return new Response(success ? 'ok' : 'slow down')
} }
