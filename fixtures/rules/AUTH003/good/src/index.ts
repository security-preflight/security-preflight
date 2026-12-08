import { jwtVerify } from 'jose'
export default { async fetch(request, env) {
  const token = (request.headers.get('authorization') || '').slice(7)
  const { payload } = await jwtVerify(token, new TextEncoder().encode(env.JWT_SECRET), { algorithms: ['HS256'] })
  return new Response(payload.role === 'admin' ? 'admin' : 'user')
} }
