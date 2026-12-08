import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf } from '../helpers';
import { bindingNames } from '../../surface/effects';

export const CF011: Rule = {
  id: 'CF011',
  title: 'Public R2 bucket that also stores private uploads',
  severity: 'medium',
  category: 'platform',
  pack: 'cloudflare',
  experimental: true,
  note: 'Whether a bucket is public (r2.dev or a custom domain) is set in the dashboard, not in the config. This rule only sees r2.dev URLs in code next to uploads.',
  docs: {
    why: 'Objects in a public bucket can be fetched by anyone who has (or guesses) the key. If private uploads (IDs, invoices, chat media) share the bucket, they are public too.',
    fix: 'Keep private uploads in a bucket with no public access and serve them through a Worker route that checks the caller, or use short-lived presigned URLs.',
    verify: 'In the dashboard: R2 > bucket > Settings shows Public access disabled for the private bucket.',
    bad: 'Private uploads written to a bucket served at pub-….r2.dev',
    good: 'Private uploads in a non-public bucket, served by GET /api/files/:id behind requireUser',
    refs: ['https://developers.cloudflare.com/r2/buckets/public-buckets/'],
  },
  review: {
    question: 'Is this bucket public, and does it store files users expect to be private?',
    confirm_if: 'both',
    dismiss_if: 'the bucket only holds public media',
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      const t = ctx.text(file) ?? '';
      const m = /https:\/\/pub-[0-9a-f]{32}\.r2\.dev/.exec(t);
      if (!m) continue;
      const b = bindingNames(ctx, file);
      const upload = model.calls.find(c => /\.put$/.test(c.callee) && b.r2.has(c.callee.split('.').slice(-2)[0]));
      if (!upload) continue;
      const line = t.slice(0, m.index).split('\n').length;
      out.push({
        rule: 'CF011',
        project: p.root,
        file,
        line,
        evidence: lineOf(ctx, file, line),
        anchor: 'r2dev',
        status: 'needs_review',
      });
    }
    return out;
  },
};
