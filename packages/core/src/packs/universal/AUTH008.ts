import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { routeId, describe } from '../../surface/index';
import { unguarded, routeText, THROTTLE } from '../helpers';

export const OPS_PATH =
  /(^|\/)(cron|crons|tasks?|jobs?|seed|seeds|migrate|migrations?|reset-db|resetdb|db-reset|reset-all|debug|test|tests|backup|backups|export|exports|dump|backfill|reindex|rebuild|purge|cleanup|clean-up|init-db|initdb|setup-db|run-job|trigger|sync-now|force-sync|run-now|scheduled|tick|wipe|truncate)(\/|$|-|\.)/i;
const NOT_OPS = /password|forgot|\/auth\/|login|\.(js|css|png|jpg|svg|html)$|\/test-?drive|\/tests?\/(results?|score)/i;

export const AUTH008: Rule = {
  id: 'AUTH008',
  title: 'Operational route reachable over HTTP without a secret',
  severity: 'high',
  category: 'auth',
  pack: 'universal',
  docs: {
    why: 'Cron triggers, seed, migrate, reset, debug, backup and export routes do heavy or destructive work. Without a secret anyone can run them, as often as they like.',
    fix: 'Run scheduled work from the scheduled() handler (Cron Triggers), not a public route. If an HTTP trigger is needed, require a secret header compared in constant time, or put the path behind Cloudflare Access.',
    verify: "curl -s -o /dev/null -w '%{http_code}' -X POST <base><path>   # expect 401 or 404",
    bad: "app.post('/api/cron/run', c => runAllJobs(c.env))",
    good: 'export default { scheduled(event, env, ctx) { ctx.waitUntil(runAllJobs(env)) } }',
    refs: ['https://developers.cloudflare.com/workers/configuration/cron-triggers/'],
  },
  review: {
    question: 'Can anyone trigger this operational route without a secret?',
    confirm_if: 'no check of a secret header, Access or a service binding runs first',
    dismiss_if:
      'a check outside this code protects it, or the route only reads harmless status. A valid dismissal names the protection, for example "Cloudflare Access policy on /api/cron/*"',
  },
  run(ctx, p, env) {
    const out: RawFinding[] = [];
    for (const r of env.routes) {
      if (!unguarded(r) || !OPS_PATH.test(r.path) || NOT_OPS.test(r.path)) continue;
      if (THROTTLE.test(routeText(ctx, r))) continue; // rate-limited test or trigger routes are meant to be callable
      if (r.method === 'GET' && !r.effects.length && !/export|backup|dump|debug/i.test(r.path)) continue;
      out.push({
        rule: 'AUTH008',
        project: p.root,
        file: r.file,
        line: r.line,
        evidence: `${r.method} ${r.path}: ${describe(r)}, no guard found`,
        anchor: `${r.method} ${r.path}`,
        status: 'needs_review',
        surface: [routeId(r)],
        blocking: r.guard.status === 'none_found' || undefined,
        title: `Operational route ${r.method} ${r.path} has no guard`,
        verify: `curl -s -o /dev/null -w '%{http_code}' -X ${r.method === 'ANY' ? 'POST' : r.method.split(',')[0]} <base>${r.path.replace(/:(\w+)/g, '1').replace(/\*$/, '')}   # expect 401 or 404 (judge from source if it changes state)`,
      });
    }
    return out;
  },
};
