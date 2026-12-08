import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { routeId } from '../../surface/index';
import { routeText } from '../helpers';

export const WEB005: Rule = {
  id: 'WEB005',
  title: 'WebSocket upgrade with no origin or auth check',
  severity: 'medium',
  category: 'web',
  pack: 'universal',
  docs: {
    why: 'Browsers send cookies with WebSocket upgrades from any site and CORS does not apply. Without a check, any page can open a socket as the visitor, or anyone can join and listen.',
    fix: 'Check a token or session before accepting the upgrade, and check the Origin header against your own origins.',
    verify: 'Open a socket to the URL without a token (e.g. with websocat): it must be refused.',
    bad: "if (request.headers.get('Upgrade') === 'websocket') return stub.fetch(request)",
    good: "const user = await requireUser(request, env); if (!ALLOWED.has(request.headers.get('Origin'))) return new Response(null, { status: 403 })",
    refs: ['https://developers.cloudflare.com/durable-objects/best-practices/websockets/'],
  },
  review: {
    question: 'Can anyone open this socket and receive or send messages?',
    confirm_if: 'no token, session or origin check runs before the upgrade',
    dismiss_if: 'the socket checks a token in the URL or the first message before sending data',
  },
  run(ctx, p, env) {
    const out: RawFinding[] = [];
    for (const r of env.routes) {
      if (r.guard.status !== 'none_found') continue;
      const t = routeText(ctx, r);
      if (!/WebSocketPair|['"`]websocket['"`]|upgradeWebSocket/.test(t)) continue;
      if (/origin/i.test(t) || /token|session|auth/i.test(t)) continue;
      out.push({
        rule: 'WEB005',
        project: p.root,
        file: r.file,
        line: r.line,
        evidence: `${r.method} ${r.path} upgrades to a WebSocket with no check`,
        anchor: r.path,
        status: 'needs_review',
        surface: [routeId(r)],
      });
    }
    return out;
  },
};
