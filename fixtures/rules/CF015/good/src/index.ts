export default { async fetch(request, env) {
  console.log('request', new URL(request.url).pathname)
  return new Response('ok')
} }
