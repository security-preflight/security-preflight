import { Hono } from 'hono'
import { admin } from './admin'
import { accounts } from './accounts'
const app = new Hono()
app.get('/health', (c) => c.text('ok'))
app.route('/api/admin', admin)
app.route('/api/accounts', accounts)
export default app
