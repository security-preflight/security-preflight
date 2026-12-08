import { Hono } from 'hono'
export const accounts = new Hono()
accounts.post('/:id/plan', async (c) => { await c.env.DB.prepare('UPDATE accounts SET plan = ? WHERE id = ?').bind('pro', c.req.param('id')).run(); return c.json({}) })
