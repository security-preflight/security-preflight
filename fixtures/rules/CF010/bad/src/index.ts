export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url)
    if (url.pathname === '/room') {
      const stub = env.ROOMS.get(env.ROOMS.idFromName(url.searchParams.get('room')))
      return stub.fetch(request)
    }
    return new Response('not found', { status: 404 })
  },
}
