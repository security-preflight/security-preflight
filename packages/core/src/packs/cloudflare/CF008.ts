import type { Rule } from '../types';
import type { RawFinding } from '../../context';

const NON_PROD = /^(dev|development|preview|staging|stage|test|testing|local|qa|sandbox|beta)$/i;

export const CF008: Rule = {
  id: 'CF008',
  title: 'Production D1, KV or R2 resource also bound in a preview or dev environment',
  severity: 'low',
  category: 'platform',
  pack: 'cloudflare',
  docs: {
    why: 'A staging or dev deployment bound to the production database or bucket can corrupt or leak real data, and its weaker settings (open routes, debug output) then apply to real records.',
    fix: 'Create separate D1 databases, KV namespaces and R2 buckets for non-production environments.',
    verify: 'Compare the ids in the config: no id appears both at the top level and in a dev/preview environment.',
    bad: '"env": { "staging": { "d1_databases": [{ "binding": "DB", "database_id": "<same id as production>" }] } }',
    good: '"env": { "staging": { "d1_databases": [{ "binding": "DB", "database_id": "<staging database id>" }] } }',
    refs: ['https://developers.cloudflare.com/workers/wrangler/environments/'],
  },
  run(ctx, p) {
    const w = p.wrangler;
    if (!w) return [];
    const out: RawFinding[] = [];
    const prod = new Map(
      w.bindings
        .filter(b => !b.env && b.resource && ['d1', 'kv', 'r2'].includes(b.type))
        .map(b => [`${b.type}:${b.resource}`, b]),
    );
    for (const b of w.bindings) {
      if (!b.env || !NON_PROD.test(b.env) || !b.resource) continue;
      if (!prod.has(`${b.type}:${b.resource}`)) continue;
      out.push({
        rule: 'CF008',
        project: p.root,
        file: w.file,
        line: b.line,
        evidence: `env ${b.env} binds ${b.binding} to the same ${b.type.toUpperCase()} resource as production`,
        anchor: `${b.env}:${b.binding}`,
        status: 'confirmed',
        severity: b.type === 'd1' ? 'medium' : 'low',
      });
    }
    return out;
  },
};
