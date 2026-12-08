import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { keyLine } from '../../project/wrangler';
import { SEC006 } from '../universal/SEC006';

export const CF015: Rule = {
  id: 'CF015',
  title: 'Workers Logs enabled while secrets may be logged',
  severity: 'info',
  category: 'platform',
  pack: 'cloudflare',
  docs: {
    why: 'With observability enabled, console output is stored and searchable in the dashboard. Any secret written to the log (see SEC006) is retained there.',
    fix: 'Fix the SEC006 findings first; then keep logs on.',
    verify: 'No SEC006 findings remain.',
    bad: '"observability": { "enabled": true } and console.log(env)',
    good: '"observability": { "enabled": true } and no secrets logged',
    refs: ['https://developers.cloudflare.com/workers/observability/logs/workers-logs/'],
  },
  run(ctx, p, env) {
    const w = p.wrangler;
    if (!w || !w.observabilityLogs) return [];
    const prior = env.priorFindings.filter(f => f.rule === 'SEC006').length;
    const n = prior || SEC006.run(ctx, p, env).length;
    if (!n) return [];
    const out: RawFinding[] = [
      {
        rule: 'CF015',
        project: p.root,
        file: w.file,
        line: keyLine(w.text, 'observability'),
        evidence: `observability is enabled and ${n} SEC006 ${n === 1 ? 'finding' : 'findings'} may write secrets to retained logs`,
        anchor: 'obs',
        status: 'confirmed',
      },
    ];
    return out;
  },
};
