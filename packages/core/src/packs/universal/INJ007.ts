import type { Rule } from '../types';
import { routeId } from '../../surface/index';
import { sqlHits } from './sql-trace';

export const INJ007: Rule = {
  id: 'INJ007',
  title: 'SQL built from a value the scan could not trace, on a route with no guard',
  severity: 'high',
  category: 'injection',
  pack: 'universal',
  experimental: true,
  note: 'Values the scan cannot trace are usually SQL fragments built by helpers in other files, so most of these reviews are not real. Needs a cross-file trace of SQL fragments.',
  docs: {
    why: 'SQL is assembled from a value whose origin the scan cannot follow, inside a route anyone can call. If any part of it comes from the request, a caller can change the query.',
    fix: 'Bind values with placeholders; build fragments only from constants or an allowlist.',
    verify:
      "Send a value containing a single quote (') to the route: the query must still work and return no SQL error.",
    bad: 'env.DB.prepare(`SELECT * FROM t WHERE ${buildWhere(c.req.queries())}`).all()',
    good: "env.DB.prepare('SELECT * FROM t WHERE a = ?').bind(a).all()",
    refs: ['https://developers.cloudflare.com/d1/worker-api/prepared-statements/'],
  },
  review: {
    question:
      'Can the interpolated value come from a caller (request, stored user data), and is it not limited to a fixed allowlist?',
    confirm_if: 'any caller-controlled text reaches the interpolated part',
    dismiss_if: 'the value is a constant, an allowlisted column name, a number, or placeholders such as ?, ?, ?',
  },
  run(ctx, p, env) {
    return sqlHits(ctx, p, env.routes)
      .filter(h => !h.tainted)
      .map(h => ({
        rule: 'INJ007',
        project: p.root,
        file: h.file,
        line: h.line,
        evidence: h.evidence,
        anchor: h.anchor,
        status: 'needs_review' as const,
        severity: 'high' as const,
        surface: h.open.slice(0, 20).map(routeId),
        title: `SQL built from a value the scan could not trace (${h.culprit.slice(0, 40)}) on a route with no guard`,
        review: {
          question: `Where does ${h.culprit.slice(0, 60)} come from, and can a caller of ${h.open[0].method} ${h.open[0].path} influence it?`,
          confirm_if: 'any part of it comes from the request or from data a user stored',
          dismiss_if: 'it is built only from constants, an allowlist or placeholders (?, ?, ?)',
        },
      }));
  },
};
