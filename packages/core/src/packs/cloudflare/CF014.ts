import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { routeId } from '../../surface/index';
import { callsIn } from '../../surface/resolve';
import { stringOf } from '../../surface/effects';

export const CF014: Rule = {
  id: 'CF014',
  title: 'D1 query on a public route filters on columns with no index',
  severity: 'medium',
  category: 'platform',
  pack: 'cloudflare',
  experimental: true,
  note: 'Needs the schema from migrations to know which columns are indexed; the migration reader is a simple tokenizer and misses indexes created outside migrations. The unbounded-query half of this rule is DATA005.',
  docs: {
    why: 'D1 bills and throttles by rows read. A public route that scans a table on every call (WHERE on an unindexed column) can be used to run up cost or overload the database.',
    fix: 'Add an index for the filtered column (CREATE INDEX … ON table(column)) and a LIMIT.',
    verify: 'wrangler d1 execute <db> --command "EXPLAIN QUERY PLAN <query>" shows SEARCH … USING INDEX, not SCAN.',
    bad: 'SELECT * FROM bookings WHERE email = ?   -- no index on email',
    good: 'CREATE INDEX idx_bookings_email ON bookings(email);',
    refs: ['https://developers.cloudflare.com/d1/best-practices/use-indexes/'],
  },
  review: {
    question: 'Is the filtered column indexed in the production database?',
    confirm_if: 'there is no index on it',
    dismiss_if: 'an index exists or the table is tiny',
  },
  run(ctx, p, env) {
    const out: RawFinding[] = [];
    const indexed = new Set<string>();
    const pk = new Set<string>();
    for (const f of p.files) {
      if (!/\.sql$/i.test(f)) continue;
      const t = ctx.text(f) ?? '';
      for (const m of t.matchAll(
        /create\s+(?:unique\s+)?index\s+(?:if\s+not\s+exists\s+)?\w+\s+on\s+"?(\w+)"?\s*\(\s*"?(\w+)/gi,
      ))
        indexed.add(`${m[1].toLowerCase()}.${m[2].toLowerCase()}`);
      for (const m of t.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?"?(\w+)"?\s*\(([\s\S]*?)\);/gi)) {
        for (const c of m[2].matchAll(/^\s*"?(\w+)"?[^,\n]*\b(primary key|unique)\b/gim))
          pk.add(`${m[1].toLowerCase()}.${c[1].toLowerCase()}`);
      }
    }
    if (!indexed.size && !pk.size) return out;
    for (const r of env.routes) {
      if (r.guard.status !== 'none_found' || !r.handler) continue;
      const m = ctx.model(r.handler.file);
      if (!m) continue;
      for (const c of callsIn(m, r.handler.start, r.handler.end)) {
        if (!/\.prepare$/.test(c.callee)) continue;
        const sql = stringOf(m, c.args[0], c.fnId);
        const tm = /\bfrom\s+"?(\w+)"?[^;]*?\bwhere\s+(?:\w+\.)?"?(\w+)"?\s*(=|like|in)\s/i.exec(sql);
        if (!tm) continue;
        const key = `${tm[1].toLowerCase()}.${tm[2].toLowerCase()}`;
        if (indexed.has(key) || pk.has(key) || tm[2].toLowerCase() === 'id' || tm[2].toLowerCase() === 'rowid')
          continue;
        out.push({
          rule: 'CF014',
          project: p.root,
          file: r.handler.file,
          line: c.line,
          evidence: `${r.method} ${r.path}: WHERE ${tm[2]} on ${tm[1]} with no index found in migrations`,
          anchor: key,
          status: 'needs_review',
          surface: [routeId(r)],
        });
      }
    }
    return out;
  },
};
