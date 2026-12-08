import { verifyToken } from './auth'
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url)
    if (url.pathname === '/ws') {
      const ok = await verifyToken(url.searchParams.get('token'), env)
      if (!ok) return new Response('unauthorized', { status: 401 })
      const pair = new WebSocketPair()
      pair[1].accept()
      return new Response(null, { status: 101, webSocket: pair[0] })
    }
    return new Response('not found', { status: 404 })
  },
}
