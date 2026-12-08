export default { async fetch(request, env) {
  console.log('auth', request.headers.get('authorization'))
  return new Response('ok')
} }
