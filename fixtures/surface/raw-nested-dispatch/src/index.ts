import { handleApi } from './api'
export default { async fetch(request: Request, env: any) {
  const url = new URL(request.url)
  if (url.pathname.startsWith('/api/')) return handleApi(request, env, url.pathname.slice('/api'.length))
  return new Response('home')
} }
