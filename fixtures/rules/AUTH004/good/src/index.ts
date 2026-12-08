async function sha256(s) { return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s))) }
export default { async fetch(request, env) {
  const [a, b] = await Promise.all([sha256(request.headers.get('x-api-key') || ''), sha256(env.API_KEY)])
  if (!crypto.subtle.timingSafeEqual(a, b)) return new Response('no', { status: 401 })
  return new Response('ok')
} }
