async function cleanup(env) { await env.DB.prepare('DELETE FROM logs').run() }
export default {
  async fetch() { return new Response('ok') },
  async scheduled(event, env, ctx) { ctx.waitUntil(cleanup(env)) },
}
