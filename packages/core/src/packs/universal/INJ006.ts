import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf, classify } from '../helpers';

const ORM_WRITE = /\.(create|createMany|update|updateMany|upsert|insert|insertOne|insertMany|updateOne|set|values)$/;

export const INJ006: Rule = {
  id: 'INJ006',
  title: 'Request body written whole into the database (mass assignment)',
  severity: 'high',
  category: 'injection',
  pack: 'universal',
  docs: {
    why: 'When every field of the body becomes a column, a caller can set fields the form never showed: role, owner, price, paid, is_admin.',
    fix: 'Copy only the fields the caller may change into a new object (an allowlist), then write that.',
    verify: 'Send an extra field such as "role":"admin" or "price":0: it must be ignored.',
    bad: 'const b = await c.req.json(); for (const [k, v] of Object.entries(b)) sets.push(`${k} = ?`)',
    good: "const { name, phone } = await c.req.json(); db.prepare('UPDATE users SET name = ?, phone = ? WHERE id = ?').bind(name, phone, id)",
    refs: ['https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html'],
  },
  review: {
    question: 'Can a caller set columns they should not (role, owner, price) through this write?',
    confirm_if: 'keys from the body become column names or ORM fields without an allowlist',
    dismiss_if: 'only allowlisted keys are written',
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      const text = ctx.text(file) ?? '';
      for (const c of model.calls) {
        if (
          /^Object\.(keys|entries)$/.test(c.callee) &&
          c.args[0] &&
          classify(model, c.args[0], c.fnId) === 'tainted'
        ) {
          const fn = model.functions[c.fnId - 1];
          if (!fn) continue;
          const body = text.slice(fn.start, fn.end);
          if (
            !/\b(UPDATE\s+\w+\s+SET|INSERT\s+INTO)\b/i.test(body) ||
            !/\$\{\s*(k|key|col|column|field|name)\s*\}/.test(body)
          )
            continue;
          if (
            /ALLOWED|allow(ed)?(Keys|Fields|Columns|List)|\.includes\(\s*(k|key|col|field)\s*\)|\.has\(\s*(k|key|col|field)\s*\)|\.test\(\s*(k|key|col|field)\s*\)|PATCHABLE|EDITABLE|WRITABLE/i.test(
              body,
            )
          )
            continue;
          out.push({
            rule: 'INJ006',
            project: p.root,
            file,
            line: c.line,
            evidence: lineOf(ctx, file, c.line),
            anchor: c.text.slice(0, 60),
            status: 'needs_review',
          });
        }
        if (ORM_WRITE.test(c.callee) && /prisma|db|drizzle|knex|supabase|mongo|collection|model/i.test(c.callee)) {
          const a = c.args[0];
          const data = a?.k === 'obj' && a.keys?.includes('data') ? a.parts![a.keys.indexOf('data')] : a;
          if (!data) continue;
          const whole =
            (data.k === 'id' || data.k === 'mem') &&
            classify(model, data, c.fnId) === 'tainted' &&
            /^(body|data|payload|input|req\.body|await)/.test(data.text);
          const spread =
            data.k === 'obj' &&
            data.keys?.some((k, i) => k === '...' && classify(model, data.parts![i], c.fnId) === 'tainted');
          if (whole || spread)
            out.push({
              rule: 'INJ006',
              project: p.root,
              file,
              line: c.line,
              evidence: lineOf(ctx, file, c.line),
              anchor: c.text.slice(0, 60),
              status: 'needs_review',
            });
        }
      }
    }
    return out;
  },
};
