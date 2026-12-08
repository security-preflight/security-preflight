// Harbor Hotel API as one large fetch handler: the same app, written without a router.
import { handleAdmin } from './admin.js';

const json = (status, body, headers = {}) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (method === 'OPTIONS') return new Response(null, { status: 204 });

    if (path === '/api/rooms' && method === 'GET') {
      const rows = await env.DB.prepare('SELECT id, name, price FROM rooms ORDER BY price LIMIT 100').all();
      return json(200, rows.results);
    }

    if (path === '/api/search') {
      const q = url.searchParams.get('q') || '';
      const rows = await env.DB.prepare("SELECT id, name FROM rooms WHERE name LIKE '%" + q + "%' LIMIT 20").all();
      return json(200, rows.results);
    }

    if (path.startsWith('/api/admin/')) {
      return handleAdmin(request, env, path);
    }

    if (method === 'POST') {
      switch (path) {
        case '/api/bookings': {
          const b = await request.json();
          await env.DB.prepare('INSERT INTO bookings (room_id, guest_email, nights) VALUES (?, ?, ?)').bind(b.roomId, b.email, b.nights).run();
          return json(201, { ok: true });
        }
        case '/api/concierge': {
          const { question } = await request.json();
          const r = await fetch('https://api.openai.com/v1/chat/completions', {
            method: 'POST',
            headers: { authorization: 'Bearer ' + env.OPENAI_API_KEY, 'content-type': 'application/json' },
            body: JSON.stringify({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: question }] }),
          });
          return json(200, await r.json());
        }
        case '/api/contact': {
          const b = await request.json();
          await env.MAIL.send(b.message);
          return json(200, { ok: true });
        }
        case '/api/webhooks/stripe': {
          const event = await request.json();
          if (event.type === 'checkout.session.completed') {
            await env.DB.prepare('UPDATE bookings SET paid = 1 WHERE id = ?').bind(event.data.object.client_reference_id).run();
          }
          return json(200, { received: true });
        }
        case '/api/tasks/reset-demo': {
          await env.DB.exec('DELETE FROM bookings; DELETE FROM guests;');
          return json(200, { ok: true });
        }
      }
    }

    if (/^\/api\/rooms\/(\d+)\/photo$/.test(path) && method === 'PUT') {
      await env.PHOTOS.put(url.searchParams.get('key'), request.body);
      return json(200, { ok: true });
    }

    return env.ASSETS.fetch(request);
  },
};
