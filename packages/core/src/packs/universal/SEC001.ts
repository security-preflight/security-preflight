import type { Rule } from '../types';
import { secretHits } from './secret-scan';

export const SEC001: Rule = {
  id: 'SEC001',
  title: 'Hardcoded secret in source or config',
  severity: 'critical',
  category: 'secrets',
  pack: 'universal',
  allFiles: true,
  docs: {
    why: 'Anyone who can read the repository, a backup or a build can use this key. Keys in git history stay there after the line is deleted.',
    fix: 'Move the value to a secret store (wrangler secret put, .dev.vars locally) and read it from env. Rotate the key: it must be treated as leaked.',
    steps: [
      'Rotate the key at the provider.',
      'Store the new value with `wrangler secret put NAME` (or the platform secret store).',
      'Replace the literal with env.NAME.',
      'Remove the old value from git history if the repository is shared.',
    ],
    verify: 'Run the scan again: the finding is gone, and the provider shows the old key as revoked.',
    bad: "const stripe = new Stripe('sk_live_…')",
    good: 'const stripe = new Stripe(env.STRIPE_SECRET_KEY)',
    refs: ['https://developers.cloudflare.com/workers/configuration/secrets/'],
  },
  review: {
    question: 'Is this value a real credential (not a public identifier, a test key or a hash)?',
    confirm_if: 'it grants access to an account or API',
    dismiss_if: 'it is a public key, a test-mode key, a checksum or an example',
  },
  run(ctx, p) {
    return secretHits(ctx, p)
      .filter(h => !h.isPublic)
      .map(h => ({
        rule: 'SEC001',
        project: p.root,
        file: h.file,
        line: h.line,
        evidence: h.evidence,
        group: `${h.type}:${h.name ?? ''}`,
        anchor: `${h.type}:${h.name ?? ''}`,
        status: h.confirmed ? ('confirmed' as const) : ('needs_review' as const),
        severity: h.confirmed ? ('critical' as const) : ('high' as const),
        title: h.confirmed ? `${h.label} hardcoded in source` : `Possible secret: ${h.label}`,
      }));
  },
};
