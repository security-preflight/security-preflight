export const onRequest = async (context) => {
  const jwt = context.request.headers.get('cf-access-jwt-assertion')
  if (!jwt || !(await verifyAccessJwt(jwt, context.env))) return new Response('forbidden', { status: 403 })
  return context.next()
}
