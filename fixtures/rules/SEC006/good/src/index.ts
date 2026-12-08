export default { async fetch(request, env) {
  console.log('auth present', !!request.headers.get('authorization'))
  return new Response('ok')
} }
