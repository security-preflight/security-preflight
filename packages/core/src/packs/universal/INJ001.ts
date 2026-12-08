import type { Rule } from '../types';
import { sqlHits } from './sql-trace';

export const INJ001: Rule = {
  id: 'INJ001',
  title: 'SQL built from request input',
  severity: 'high',
  category: 'injection',
  pack: 'universal',
  docs: {
    why: "When request input is pasted into SQL, a caller can change the query: read other users' rows, change data, or drop tables.",
    fix: 'Use placeholders and bind values: prepare("… WHERE id = ?").bind(id). For column or table names, pick from a fixed allowlist.',
    verify:
      "Send a value containing a single quote (') to the route: the query must still work and return no SQL error.",
    bad: "env.DB.prepare(`SELECT * FROM bookings WHERE email = '${email}'`).all()",
    good: "env.DB.prepare('SELECT * FROM bookings WHERE email = ?').bind(email).all()",
    refs: ['https://developers.cloudflare.com/d1/worker-api/prepared-statements/'],
  },
  run(ctx, p, env) {
    // Only values traced to request input. Untraced values are INJ007 (experimental).
    return sqlHits(ctx, p, env.routes)
      .filter(h => h.tainted)
      .map(h => ({
        rule: 'INJ001',
        project: p.root,
        file: h.file,
        line: h.line,
        evidence: h.evidence,
        anchor: h.anchor,
        status: 'confirmed' as const,
        title: `Request input pasted into SQL (${h.culprit.slice(0, 40)})`,
      }));
  },
};
