export async function handleApi(req: Request, env: any, sub: string) {
  if (sub === '/bookings' && req.method === 'GET') return new Response('[]')
  if (sub === '/bookings' && req.method === 'POST') { await env.DB.prepare('INSERT INTO bookings (a) VALUES (1)').run(); return new Response('ok') }
  return new Response('nf', { status: 404 })
}
