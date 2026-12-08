export default { async fetch(request, env) {
  const secret = env.JWT_SECRET || 'dev-secret-123456'
  return new Response(String(secret.length))
} }
