import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { routeId } from '../../surface/index';
import { callsIn } from '../../surface/resolve';
import { stringOf } from '../../surface/effects';

export const DATA005: Rule = {
  id: 'DATA005',
  title: 'Public list endpoint with an unbounded query',
  severity: 'low',
  category: 'data',
  pack: 'universal',
  docs: {
    why: 'A public route that returns every row grows with your data: slow responses, high database read costs, and a free bulk export for scrapers.',
    fix: 'Add LIMIT with a maximum page size and paginate (cursor or offset).',
    verify: 'Call the route: the response holds at most the page size.',
    bad: "app.get('/api/products', c => c.env.DB.prepare('SELECT * FROM products').all())",
    good: "c.env.DB.prepare('SELECT * FROM products ORDER BY id LIMIT ?').bind(Math.min(limit, 50)).all()",
    refs: ['https://developers.cloudflare.com/d1/platform/pricing/'],
  },
  run(ctx, p, env) {
    const out: RawFinding[] = [];
    for (const r of env.routes) {
      if (r.guard.status !== 'none_found' || r.method !== 'GET' || !r.handler) continue;
      const m = ctx.model(r.handler.file);
      if (!m) continue;
      for (const c of callsIn(m, r.handler.start, r.handler.end)) {
        if (!/\.prepare\(\)\.(all|raw)$|\.prepare\(\)\.bind\(\)\.(all|raw)$/.test(c.callee)) continue;
        const prep = m.calls.find(x => /\.prepare$/.test(x.callee) && x.start >= c.start && x.end <= c.end);
        if (!prep) continue;
        const sql = stringOf(m, prep.args[0], prep.fnId);
        if (
          !/^\s*select\b/i.test(sql) ||
          /\blimit\b/i.test(sql) ||
          /count\(|sum\(|avg\(|max\(|min\(|group by/i.test(sql)
        )
          continue;
        if (/\bwhere\b[^;]*\b(id|\w+_id|slug|token|code)\s*=\s*\?/i.test(sql)) continue;
        out.push({
          rule: 'DATA005',
          project: p.root,
          file: r.handler.file,
          line: c.line,
          evidence: `${r.method} ${r.path}: ${sql.replace(/\s+/g, ' ').slice(0, 100)}`,
          anchor: `${r.path}`,
          status: 'confirmed',
          surface: [routeId(r)],
        });
        break;
      }
    }
    return out;
  },
};
