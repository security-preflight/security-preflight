import { Hono } from 'hono'
import { bearerAuth } from 'hono/bearer-auth'
export const admin = new Hono()
admin.use('*', bearerAuth({ token: 'x' }))
admin.delete('/users/:id', async (c) => { await c.env.DB.prepare('DELETE FROM users WHERE id = ?').bind(c.req.param('id')).run(); return c.json({}) })
