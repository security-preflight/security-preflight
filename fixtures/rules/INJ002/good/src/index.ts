import { Hono } from 'hono'
const app = new Hono()

function escapeHtml(s) { return String(s).replace(/[&<>"']/g, (ch) => '&#' + ch.charCodeAt(0) + ';') }
app.get('/hello', (c) => c.html(`<h1>Hello ${escapeHtml(c.req.query('name'))}</h1>`))

export default app
