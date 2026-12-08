export async function onRequestPatch(context) { await context.env.DB.prepare('UPDATE shifts SET a = 1 WHERE id = ?').bind(context.params.id).run(); return new Response('ok') }
