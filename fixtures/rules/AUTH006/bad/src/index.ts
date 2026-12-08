export default { async fetch(request, env) {
  const otp = String(Math.floor(100000 + Math.random() * 900000))
  await env.KV.put('otp:' + 'x', otp, { expirationTtl: 300 })
  return new Response('sent')
} }
