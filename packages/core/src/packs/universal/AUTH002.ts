import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { ADMIN_PATH, routeId, describe } from '../../surface/index';
import { AUTH_FLOW_PATH, WEBHOOK_PATH, isSafeMethod, isWrite, unguarded } from '../helpers';

const MANAGE_PATH =
  /\/(settings|config|users?|staff|vendors?|manage|update|delete|remove|import|bulk|roles?|permissions?|accounts?|tenants?|properties|hotels?|billing|plans?|prices?|coupons?|refunds?)(\/|$)/i;

export const AUTH002: Rule = {
  id: 'AUTH002',
  title: 'Sensitive route with no guard found',
  severity: 'high',
  category: 'auth',
  pack: 'universal',
  docs: {
    why: 'The route changes data or is an admin route, and no check of who is calling runs before its code. Anyone who finds the URL can use it.',
    fix: 'Put the route behind the auth middleware (or an early return when the session is missing), and check the caller may act on this record.',
    steps: [
      'Register the auth middleware for this path before the route, or add an early 401 return.',
      'For admin routes also check the role from the verified session.',
    ],
    verify: "curl -s -o /dev/null -w '%{http_code}' -X <METHOD> <base><path>   # expect 401 or 403",
    bad: "app.delete('/api/admin/users/:id', async c => { await c.env.DB.prepare('DELETE FROM users WHERE id = ?').bind(c.req.param('id')).run() })",
    good: "app.use('/api/admin/*', requireAdmin)\napp.delete('/api/admin/users/:id', …)",
    refs: ['https://owasp.org/Top10/A01_2021-Broken_Access_Control/'],
  },
  review: {
    question: 'Can a caller with no login reach this route and change data?',
    confirm_if: 'no check runs before the handler (middleware, Cloudflare Access or a gateway included)',
    dismiss_if:
      'a check outside this code protects it, or it is meant to be public. A valid dismissal names the protection, for example "protected by a Cloudflare Access policy on /api/superadmin/*" or "reachable only through a service binding"',
  },
  run(ctx, p, env) {
    const groups = new Map<string, RawFinding & { n: number }>();
    for (const r of env.routes) {
      if (!unguarded(r)) continue;
      if (AUTH_FLOW_PATH.test(r.path) || WEBHOOK_PATH.test(r.path)) continue;
      const admin = ADMIN_PATH.test(r.path);
      const write = isWrite(r);
      if (!r.effects.some(e => e !== 'admin_op')) continue; // a page shell or redirect: nothing to protect in this handler
      const sensitive =
        (admin && (write || r.effects.includes('db_read') || !isSafeMethod(r.method))) ||
        (!isSafeMethod(r.method) && write && (MANAGE_PATH.test(r.path) || /DELETE|PUT|PATCH/.test(r.method)));
      if (!sensitive) continue;
      const segs = r.path.split('/').filter(Boolean).slice(0, 3).join('/');
      const key = `${r.file}|${segs}`;
      const g = groups.get(key);
      const ev = `${r.method} ${r.path}: ${describe(r)}, no guard found`;
      // blocking when the extractor saw no guard at all (never when unclear) on an admin path or a destructive method
      const blocking = r.guard.status === 'none_found' && (admin || /DELETE|PUT|PATCH/.test(r.method));
      if (g) {
        g.n++;
        g.surface!.push(routeId(r));
        if (admin && write) g.severity = 'critical';
        if (blocking) g.blocking = true;
        continue;
      }
      groups.set(key, {
        rule: 'AUTH002',
        project: p.root,
        file: r.file,
        line: r.line,
        evidence: ev,
        group: '/' + segs,
        anchor: '/' + segs,
        status: 'needs_review',
        severity: admin && write ? 'critical' : 'high',
        surface: [routeId(r)],
        n: 1,
        blocking: blocking || undefined,
        title: admin
          ? `Admin route ${r.method} ${r.path} has no guard`
          : `${r.method} ${r.path} changes data with no guard`,
        verify: `curl -s -o /dev/null -w '%{http_code}' -X ${r.method === 'ANY' ? 'POST' : r.method.split(',')[0]} <base>${r.path.replace(/:(\w+)/g, '1').replace(/\*$/, '')}   # expect 401 or 403`,
      });
    }
    // one finding per group, but keep each route's line for grouping
    const out: RawFinding[] = [];
    for (const g of groups.values()) {
      const { n, ...f } = g;
      if (n > 1)
        f.title = `${n} ${f.title!.startsWith('Admin') ? 'admin routes' : 'data-changing routes'} under /${(f.group ?? '').replace(/^\//, '')} have no guard`;
      out.push(f);
      for (const sid of (f.surface ?? []).slice(1)) {
        const r = env.routes.find(x => routeId(x) === sid && x.file === f.file);
        if (r)
          out.push({
            ...f,
            line: r.line,
            evidence: `${r.method} ${r.path}: ${describe(r)}, no guard found`,
            surface: [sid],
          });
      }
    }
    return out;
  },
};
