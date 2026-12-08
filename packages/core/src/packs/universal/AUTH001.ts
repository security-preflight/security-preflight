import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf } from '../helpers';
import { ADMIN_PATH } from '../../surface/index';
import { routeId } from '../../surface/index';

const ID_HEADER =
  /^(x-(user|admin|staff|account|member|customer|owner|tenant|role|uid|employee|vendor|waiter|manager|operator|auth-user|email)[\w-]*|x-is-admin|x-admin)$/i;
const READ_CALL = /(^|\.)(header|get|getHeader)$/;

export const AUTH001: Rule = {
  id: 'AUTH001',
  title: 'User identity is read from a header the caller controls',
  severity: 'high',
  category: 'auth',
  pack: 'universal',
  docs: {
    why: 'Anyone can send this header with any value. If the app decides who the caller is from it, any visitor can act as any user, including an admin.',
    fix: 'Take the user from a verified session cookie or a signed token checked on the server. Use the id inside the verified session, never a header the browser sets.',
    steps: [
      'Issue a session (random token stored server-side, or a signed JWT) at login.',
      'In the guard, verify the session and load the user from it.',
      'Remove every read of the identity header.',
    ],
    verify: "curl -s -o /dev/null -w '%{http_code}' -H 'X-User-ID: 1' <base>/<admin route>   # expect 401",
    bad: "const userId = c.req.header('X-User-ID'); if (!userId) return c.json({ error: 'Unauthorized' }, 401)",
    good: 'const session = await getSession(c); if (!session) return c.json({ error: "Unauthorized" }, 401); const userId = session.userId',
    refs: ['https://owasp.org/Top10/A01_2021-Broken_Access_Control/'],
  },
  review: {
    question:
      "Is this header set by a trusted proxy that strips the caller's copy, or is it sent by the browser or app?",
    confirm_if: 'the browser, the app or any caller sets it, and access decisions depend on it',
    dismiss_if:
      'a gateway in front of the Worker removes the incoming header and sets it after verifying a session. A valid dismissal names it, for example "set by our API gateway after a session check; the Worker is reachable only through a service binding"',
  },
  run(ctx, p, env) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      for (const c of model.calls) {
        if (!READ_CALL.test(c.callee) || !/(req|request|headers|header)/i.test(c.callee)) continue;
        const a = c.args[0];
        if (!a || a.k !== 'str' || !ID_HEADER.test(a.value ?? '')) continue;
        if (/\.set$|\.append$/.test(c.callee)) continue;
        // a shared secret sent in a header (x-admin-password, x-admin-key) or compared with env is a key check, not an identity claim
        if (/-(password|passwd|pass|key|token|secret|pin|code)$/i.test(a.value ?? '')) continue;
        if (/(===|!==|==|!=)\s*(c\.)?env\.|env\.\w+\s*(===|!==|==|!=)/.test(lineOf(ctx, file, c.line))) continue;
        const header = (a.value ?? '').toLowerCase();
        const affected = env.routes.filter(r => r.guard.clientHeaders.includes(header));
        const critical = affected.some(r => ADMIN_PATH.test(r.path) || r.effects.some(e => /write/.test(e)));
        out.push({
          rule: 'AUTH001',
          project: p.root,
          file,
          line: c.line,
          evidence: lineOf(ctx, file, c.line),
          group: header,
          anchor: header,
          status: 'needs_review',
          severity: critical ? 'critical' : 'high',
          // identity from a client header on admin or data-changing routes must be answered before a deploy
          blocking: critical || undefined,
          title: `User identity is read from the ${a.value} header, which the caller controls`,
          surface: affected.slice(0, 20).map(routeId),
          verify: affected.length
            ? `curl -s -o /dev/null -w '%{http_code}' -H '${a.value}: 1' <base>${affected.find(r => ADMIN_PATH.test(r.path))?.path ?? affected[0].path}   # expect 401` +
              (affected.length > 1 ? ` (${affected.length} routes rely on this header)` : '')
            : undefined,
        });
      }
    }
    return out;
  },
};
