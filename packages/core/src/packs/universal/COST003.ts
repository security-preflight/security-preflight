import type { Rule } from '../types';
import { AI_PROVIDERS, costFindings } from './cost-common';

export const COST003: Rule = {
  id: 'COST003',
  title: 'Route with no guard starts paid automation',
  severity: 'medium',
  category: 'cost',
  pack: 'universal',
  docs: {
    why: 'Scraping runs (Apify, scraping APIs), browser rendering and media generation cost money per call. An open route lets anyone run them.',
    fix: 'Require a login or a secret, add a rate limit, and queue expensive jobs with a per-account quota.',
    verify: 'Call the route without a login: it refuses.',
    bad: "app.post('/api/scrape', async c => fetch(`https://api.apify.com/v2/acts/x/runs?token=${c.env.APIFY_TOKEN}`, { method: 'POST' }))",
    good: "app.post('/api/scrape', requireAdmin, async c => …)",
    refs: [],
  },
  review: {
    question: 'Can an anonymous caller start this paid job?',
    confirm_if: 'no login, secret or limit protects it',
    dismiss_if: 'a check outside this code protects it',
  },
  run(ctx, p, env) {
    return costFindings(
      ctx,
      p,
      env.routes,
      'COST003',
      r => r.effects.filter(e => e.startsWith('paid_api:') && !AI_PROVIDERS.has(e.slice(9))),
      'starts',
    );
  },
};
