export default { async fetch(request, env) {
  const id = crypto.randomUUID()
  await env.KV.put(`session:${id}`, JSON.stringify({ user: 1 }))
  return new Response(id)
} }
