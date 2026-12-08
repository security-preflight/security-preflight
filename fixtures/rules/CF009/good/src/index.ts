export default { async fetch(request, env) {
  const ip = request.headers.get('cf-connecting-ip') || ''
  const { success } = await env.LIMIT.limit({ key: ip })
  return new Response(success ? 'ok' : 'slow down')
} }
