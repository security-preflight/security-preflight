import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { routeId, exposureOf } from '../../surface/index';
import { callsIn } from '../../surface/resolve';
import { stringOf } from '../../surface/effects';

const OWNER =
  /\b(agency_?id|agent_?id|user_?id|owner(_?id)?|tenant(_?id)?|account_?id|org(anization)?_?id|team_?id|property_?id|hotel_?id|family_?id|circle_?id|created_by|author_?id|member_?id|customer_?id|vendor_?id|company_?id|workspace_?id|project_?id|brand_?id|restaurant_?id|caregiver_?id)\b/i;

export const DATA001: Rule = {
  id: 'DATA001',
  title: 'Record accessed by an id from the request with no owner condition (IDOR)',
  severity: 'high',
  category: 'data',
  pack: 'universal',
  docs: {
    why: "A logged-in user can change the id in the URL and read or change someone else's record, because the query only filters by that id.",
    fix: 'Add the owner or tenant condition from the verified session to the query: WHERE id = ? AND user_id = ?.',
    verify: "Log in as user A and request user B's record id: expect 404 or 403.",
    bad: "db.prepare('DELETE FROM bookings WHERE id = ?').bind(c.req.param('id'))",
    good: "db.prepare('DELETE FROM bookings WHERE id = ? AND user_id = ?').bind(c.req.param('id'), session.userId)",
    refs: [
      'https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html',
    ],
  },
  review: {
    question:
      'Is ownership checked somewhere before this query (a previous lookup, a scope helper), or can any logged-in user reach any id?',
    confirm_if: 'nothing ties the id to the caller',
    dismiss_if: 'a prior query or helper checks the caller owns the record, or the records are not private',
  },
  run(ctx, p, env) {
    const out: RawFinding[] = [];
    for (const r of env.routes) {
      if (
        r.guard.status !== 'found' ||
        r.guard.identity_source === 'client_header' ||
        exposureOf(r) !== 'authenticated'
      )
        continue;
      if (!r.inputs.some(i => /^params\./.test(i))) continue;
      const h = r.handler;
      if (!h) continue;
      const m = ctx.model(h.file);
      if (!m) continue;
      const bodyText = (ctx.text(h.file) ?? '').slice(h.start, h.end);
      if (
        /hotelAllowed|scopeCond|assertOwner|canAccess|checkOwner|ownsRecord|requireOwner|hasAccess|isMember|memberOf|requireMember/.test(
          bodyText,
        )
      )
        continue;
      // ownership compared after the read: if (row.driver_id !== me.id) return 403
      if (/\b\w+\.(\w*_id|owner\w*|tenant\w*|created_by)\s*!==?\s*\w/.test(bodyText)) continue;
      const calls = callsIn(m, h.start, h.end);
      let ownerChecked = false;
      for (const c of calls) {
        if (!/\.prepare$/.test(c.callee)) continue;
        const sql = stringOf(m, c.args[0], c.fnId);
        if (OWNER.test(sql.split(/\bwhere\b/i)[1] ?? '')) {
          ownerChecked = true;
          continue;
        }
        if (ownerChecked) continue; // a previous query already tied the record to the caller
        const bind = calls.find(b => b.start === c.start && /prepare\(\)\.bind$/.test(b.callee));
        // only ids that come straight from the request: values from a row already looked up were checked by that lookup
        if (bind && !bind.args.some(a => /param|params\b|req\.param|query\(|searchParams/.test(a.text))) continue;
        if (!/\bwhere\b/i.test(sql) || !/^\s*(select|update|delete)/i.test(sql)) continue;
        if (!/\bwhere\s+(\w+\.)?(id|\w+_id)\s*=\s*\?\s*($|;|\s*(limit|order)\b)/i.test(sql)) continue;
        if (OWNER.test(sql.split(/\bwhere\b/i)[1] ?? '')) continue;
        if (
          /^\s*select/i.test(sql) &&
          r.method === 'GET' &&
          !/password|token|email|phone|address|secret/i.test(sql) &&
          !/\*/.test(sql)
        )
          continue;
        out.push({
          rule: 'DATA001',
          project: p.root,
          file: h.file,
          line: c.line,
          evidence: `${r.method} ${r.path}: ${sql.replace(/\s+/g, ' ').slice(0, 120)}`,
          anchor: `${r.method} ${r.path}`,
          status: 'needs_review',
          surface: [routeId(r)],
          review: {
            question: `Does ${r.method} ${r.path} check that the caller owns the record before this query? The query has no owner or tenant condition.`,
            confirm_if: 'nothing ties the id to the caller',
            dismiss_if: 'a prior query or helper checks ownership, or the data is not private',
          },
        });
        break;
      }
    }
    return out;
  },
};
