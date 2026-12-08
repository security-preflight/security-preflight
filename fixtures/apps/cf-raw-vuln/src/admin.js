// Admin API: a nested dispatcher called with the path.
const json = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

function isAdmin(request) {
  return request.headers.get('x-admin') === 'true';
}

export async function handleAdmin(request, env, path) {
  if (path === '/api/admin/stats') {
    const r = await env.DB.prepare('SELECT COUNT(*) AS n FROM bookings').first();
    return json(200, r);
  }
  if (!isAdmin(request)) return json(401, { error: 'unauthorized' });
  if (path === '/api/admin/bookings' && request.method === 'GET') {
    const rows = await env.DB.prepare('SELECT * FROM bookings ORDER BY id DESC LIMIT 200').all();
    return json(200, rows.results);
  }
  const m = path.match(/^\/api\/admin\/bookings\/(\d+)$/);
  if (m && request.method === 'DELETE') {
    await env.DB.prepare('DELETE FROM bookings WHERE id = ?').bind(m[1]).run();
    return json(200, { ok: true });
  }
  if (path === '/api/admin/debug/env') {
    return json(200, env);
  }
  return json(404, { error: 'not found' });
}
