export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url)
    const email = request.headers.get('cf-access-authenticated-user-email')
    if (url.pathname === '/admin' && email === 'owner@example.com') return new Response('admin')
    return new Response('not found', { status: 404 })
  },
}
