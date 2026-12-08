import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf, classify } from '../helpers';

const USERISH =
  /^(current_?user|currentUser|user|me|session|current_?session|auth_?user|authUser|tenant|current_?tenant|account|caller|viewer|req|request|ctx|token|access_?token|user_?id|userId|tenant_?id)$/i;

export const DATA004: Rule = {
  id: 'DATA004',
  title: 'Per-request data kept in module-level state',
  severity: 'medium',
  category: 'data',
  pack: 'universal',
  docs: {
    why: 'Workers isolates (and warm serverless instances) serve many requests with the same module state. A module-level "current user" set by one request is read by another: one visitor sees another\'s data.',
    fix: 'Keep per-request values in local variables or the request context (c.set / c.get in Hono). Module scope is only for constants and caches keyed by something safe.',
    verify: 'Search for module-level let variables assigned inside handlers: none hold per-request data.',
    bad: 'let currentUser = null\napp.use(async (c, next) => { currentUser = await getUser(c); await next() })',
    good: "app.use(async (c, next) => { c.set('user', await getUser(c)); await next() })",
    refs: ['https://developers.cloudflare.com/workers/reference/how-workers-works/#isolates'],
  },
  review: {
    question: 'Does this module-level variable hold data about one request or user that another request can read?',
    confirm_if: 'it holds a user, session, tenant or request value',
    dismiss_if: 'it is a cache of shared data or the env bindings',
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      const moduleLets = new Set(model.vars.filter(v => v.fnId === 0 && v.kind === 'let').map(v => v.name));
      if (!moduleLets.size) continue;
      const reported = new Set<string>();
      for (const v of model.vars) {
        if (v.fnId === 0 || v.kind !== 'assign' || !moduleLets.has(v.name) || reported.has(v.name)) continue;
        // shadowed by a local declaration?
        if (model.vars.some(x => x.name === v.name && x.fnId !== 0 && x.kind !== 'assign' && x.kind !== 'append'))
          continue;
        const userish = USERISH.test(v.name);
        const tainted = v.init ? classify(model, v.init, v.fnId) === 'tainted' : false;
        if (!userish && !tainted) continue;
        if (/^(c\.env|env|context\.env)$/.test(v.init?.text ?? '')) continue;
        reported.add(v.name);
        out.push({
          rule: 'DATA004',
          project: p.root,
          file,
          line: v.line,
          evidence: lineOf(ctx, file, v.line),
          anchor: v.name,
          status: userish ? 'confirmed' : 'needs_review',
          title: `Module-level ${v.name} is set per request`,
        });
      }
    }
    return out;
  },
};
