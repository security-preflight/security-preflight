import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { routeId } from '../../surface/index';
import { callsIn } from '../../surface/resolve';

export const CF013: Rule = {
  id: 'CF013',
  title: 'send_email binding with unrestricted destinations used by a route with no guard',
  severity: 'medium',
  category: 'platform',
  pack: 'cloudflare',
  docs: {
    why: 'A send_email binding without destination_address or allowed_destination_addresses can mail any verified address on the account; behind an open route it can be used to flood those inboxes.',
    fix: 'Restrict the binding with destination_address or allowed_destination_addresses, and guard or rate-limit the route.',
    verify: 'The binding in the config lists the allowed destinations.',
    bad: '"send_email": [{ "name": "MAIL" }]',
    good: '"send_email": [{ "name": "MAIL", "destination_address": "owner@example.com" }]',
    refs: ['https://developers.cloudflare.com/email-routing/email-workers/send-email-workers/'],
  },
  review: {
    question: 'Can an anonymous caller trigger mail to destinations they choose?',
    confirm_if: 'the route is open and the destination comes from the request',
    dismiss_if: 'destinations are fixed or verified',
  },
  run(ctx, p, env) {
    const w = p.wrangler;
    if (!w) return [];
    const open = w.bindings.filter(b => b.type === 'send_email' && !b.resource);
    if (!open.length) return [];
    const out: RawFinding[] = [];
    for (const r of env.routes) {
      if (r.guard.status !== 'none_found') continue;
      for (const ref of r.bodyRefs) {
        const m = ctx.model(ref.file);
        if (!m) continue;
        const hit = callsIn(m, ref.start, ref.end).find(c =>
          open.some(b => new RegExp(`\\b${b.binding}\\.send$`).test(c.callee.replace(/\(\)/g, ''))),
        );
        if (!hit) continue;
        out.push({
          rule: 'CF013',
          project: p.root,
          file: ref.file,
          line: hit.line,
          evidence: `${r.method} ${r.path} sends mail through an unrestricted send_email binding`,
          anchor: r.path,
          status: 'needs_review',
          surface: [routeId(r)],
        });
        break;
      }
    }
    return out;
  },
};
