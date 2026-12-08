import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { keyLine } from '../../project/wrangler';

export const CF006: Rule = {
  id: 'CF006',
  title: 'An environment lacks bindings or vars that the top level defines',
  severity: 'medium',
  category: 'platform',
  pack: 'cloudflare',
  docs: {
    why: 'Bindings and vars are not inherited by [env.<name>] sections (Wrangler documents them as non-inheritable). Code deployed to that environment sees undefined, and fallbacks like env.SECRET || "default" quietly switch on.',
    fix: 'Repeat every binding and var the code needs inside each environment section.',
    verify: 'wrangler deploy --env <name> --dry-run lists every binding the code uses.',
    bad: '{ "vars": { "API_BASE": "…" }, "env": { "staging": { "name": "app-staging" } } }',
    good: '{ "vars": { "API_BASE": "…" }, "env": { "staging": { "vars": { "API_BASE": "…" }, "d1_databases": [ … ] } } }',
    refs: [
      'https://developers.cloudflare.com/workers/wrangler/environments/',
      'https://developers.cloudflare.com/workers/wrangler/configuration/#non-inheritable-keys',
    ],
  },
  review: {
    question: 'Does the code deployed to this environment use the missing names?',
    confirm_if: 'the environment is deployed and the code reads those names',
    dismiss_if: 'the environment is unused or the names are not needed there',
  },
  run(ctx, p) {
    const w = p.wrangler;
    if (!w || !Object.keys(w.envs).length) return [];
    const out: RawFinding[] = [];
    const topVars = w.vars.filter(v => !v.env).map(v => v.name);
    const topBindings = w.bindings.filter(b => !b.env).map(b => b.binding);
    for (const env of Object.keys(w.envs)) {
      const envVars = new Set(w.vars.filter(v => v.env === env).map(v => v.name));
      const envBindings = new Set(w.bindings.filter(b => b.env === env).map(b => b.binding));
      const missing = [...topVars.filter(v => !envVars.has(v)), ...topBindings.filter(b => !envBindings.has(b))];
      if (!missing.length) continue;
      out.push({
        rule: 'CF006',
        project: p.root,
        file: w.file,
        line: keyLine(w.text, env),
        evidence: `env ${env} does not define: ${missing.slice(0, 12).join(', ')}${missing.length > 12 ? ' …' : ''}`,
        anchor: env,
        status: 'needs_review',
      });
    }
    return out;
  },
};
