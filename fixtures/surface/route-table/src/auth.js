export async function requireSession(ctx) { const c = ctx.request.headers.get('cookie'); if (!c) return new Response('unauthorized', { status: 401 }) }
