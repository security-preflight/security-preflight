import type { Rule } from '../types';
import { AI_PROVIDERS, costFindings } from './cost-common';

export const COST001: Rule = {
  id: 'COST001',
  title: 'Route with no guard calls a paid AI API',
  severity: 'high',
  category: 'cost',
  pack: 'universal',
  docs: {
    why: 'Anyone who finds the URL can call it in a loop and spend your AI credit, or use your key as a free model proxy.',
    fix: 'Require a login or a signed token for the route, add a per-user and per-IP rate limit (Workers rate limiting binding) or Turnstile, and cap input size and output tokens.',
    verify: 'Call the route 50 times quickly without a login: it refuses (401 or 429).',
    bad: "app.post('/api/chat', async c => c.json(await openai.chat.completions.create({ messages: (await c.req.json()).messages })))",
    good: "app.post('/api/chat', requireUser, rateLimit, async c => …)",
    refs: [
      'https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/',
      'https://developers.cloudflare.com/ai-gateway/configuration/rate-limiting/',
    ],
  },
  review: {
    question: 'Can an anonymous caller trigger this AI call repeatedly?',
    confirm_if: 'no login, signed token, rate limit or challenge protects it',
    dismiss_if:
      'a limit exists outside this code (WAF rate-limit rule, AI Gateway limit) or the call is cached per input',
  },
  run(ctx, p, env) {
    return costFindings(
      ctx,
      p,
      env.routes,
      'COST001',
      r => r.effects.filter(e => e.startsWith('paid_api:') && AI_PROVIDERS.has(e.slice(9))),
      'calls',
    );
  },
};
