import { jwtVerify, createRemoteJWKSet } from 'jose'
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url)
    const JWKS = createRemoteJWKSet(new URL('https://team.cloudflareaccess.com/cdn-cgi/access/certs'))
    const { payload } = await jwtVerify(request.headers.get('cf-access-jwt-assertion'), JWKS, { audience: env.ACCESS_AUD })
    if (url.pathname === '/admin' && payload.email === 'owner@example.com') return new Response('admin')
    return new Response('not found', { status: 404 })
  },
}
