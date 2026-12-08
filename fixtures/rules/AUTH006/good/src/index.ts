export default { async fetch(request, env) {
  const otp = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, '0')
  await env.KV.put('otp:' + 'x', otp, { expirationTtl: 300 })
  return new Response('sent')
} }
