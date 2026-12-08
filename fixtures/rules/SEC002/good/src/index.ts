export default { async fetch(request, env) {
  const secret = env.JWT_SECRET
  if (!secret) throw new Error('JWT_SECRET missing')
  return new Response(String(secret.length))
} }
