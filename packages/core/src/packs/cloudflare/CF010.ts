import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { routeId } from '../../surface/index';
import { callsIn } from '../../surface/resolve';
import { classify } from '../helpers';

export const CF010: Rule = {
  id: 'CF010',
  title: 'Durable Object addressed by a name from the request with no access check',
  severity: 'medium',
  category: 'platform',
  pack: 'cloudflare',
  docs: {
    why: 'idFromName(name) with a caller-chosen name lets anyone open any room, document or session object: read its messages or write into it.',
    fix: "Check that the verified caller may use that object (membership lookup) before calling idFromName, or derive the name from the caller's verified id.",
    verify: "Request another user's room name: expect 403.",
    bad: "const stub = env.ROOMS.get(env.ROOMS.idFromName(url.searchParams.get('room')))",
    good: "if (!(await isMember(env, session.userId, room))) return new Response('forbidden', { status: 403 })",
    refs: ['https://developers.cloudflare.com/durable-objects/api/namespace/'],
  },
  review: {
    question: 'Can a caller reach an object that belongs to someone else by choosing the name?',
    confirm_if: 'no membership or ownership check happens first',
    dismiss_if: 'the object is public by design or access is checked first',
  },
  run(ctx, p, env) {
    const out: RawFinding[] = [];
    for (const r of env.routes) {
      if (r.guard.status === 'found' && r.guard.identity_source === 'verified_token') continue;
      for (const ref of r.bodyRefs) {
        const m = ctx.model(ref.file);
        if (!m) continue;
        const hit = callsIn(m, ref.start, ref.end).find(
          c => /\.idFromName$/.test(c.callee) && c.args[0] && classify(m, c.args[0], c.fnId) === 'tainted',
        );
        if (!hit) continue;
        out.push({
          rule: 'CF010',
          project: p.root,
          file: ref.file,
          line: hit.line,
          evidence: `${r.method} ${r.path}: idFromName(${hit.args[0].text.slice(0, 40)}) with no access check`,
          anchor: `${r.path}`,
          status: 'needs_review',
          surface: [routeId(r)],
        });
        break;
      }
    }
    return out;
  },
};
