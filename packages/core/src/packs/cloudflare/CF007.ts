import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { keyLine } from '../../project/wrangler';

export const CF007: Rule = {
  id: 'CF007',
  title: 'compatibility_date missing or older than 18 months',
  severity: 'low',
  category: 'platform',
  pack: 'cloudflare',
  docs: {
    why: 'The compatibility date pins runtime behaviour. A very old date keeps old behaviours (and misses security-relevant fixes to runtime defaults); a missing one makes deploys fail or pick a default you did not test.',
    fix: 'Set compatibility_date to a recent date, read the compatibility flags changelog for that span, and test.',
    verify: 'wrangler deploy --dry-run shows the new date and the tests pass.',
    bad: '"compatibility_date": "2022-01-01"',
    good: '"compatibility_date": "<a date within the last year>"',
    refs: ['https://developers.cloudflare.com/workers/configuration/compatibility-dates/'],
  },
  run(ctx, p) {
    const w = p.wrangler;
    if (!w || w.error) return [];
    const out: RawFinding[] = [];
    if (!w.compatibilityDate) {
      out.push({
        rule: 'CF007',
        project: p.root,
        file: w.file,
        line: 1,
        evidence: 'compatibility_date is not set',
        anchor: 'missing',
        status: 'confirmed',
      });
      return out;
    }
    const d = new Date(w.compatibilityDate + 'T00:00:00Z');
    const limit = new Date(ctx.now);
    limit.setUTCMonth(limit.getUTCMonth() - 18);
    if (!isNaN(d.getTime()) && d < limit)
      out.push({
        rule: 'CF007',
        project: p.root,
        file: w.file,
        line: keyLine(w.text, 'compatibility_date'),
        evidence: `compatibility_date = ${w.compatibilityDate}`,
        anchor: 'old',
        status: 'confirmed',
      });
    return out;
  },
};
