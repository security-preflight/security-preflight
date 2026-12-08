import { verifySession } from './auth'
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url)
    const session = await verifySession(request.headers.get('authorization'), env)
    if (!session) return new Response('unauthorized', { status: 401 })
    if (url.pathname === '/room') {
      const stub = env.ROOMS.get(env.ROOMS.idFromName('user-' + session.userId))
      return stub.fetch(request)
    }
    return new Response('not found', { status: 404 })
  },
}
