import { Router } from 'itty-router'
const router = Router()
router.get('/api/items', () => new Response('[]'))
router.post('/api/items', async (request, env) => { await env.DB.prepare('INSERT INTO items (a) VALUES (1)').run(); return new Response('ok') })
export default { fetch: router.handle }
