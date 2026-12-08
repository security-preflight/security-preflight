import type { Rule } from '../types';
import { costFindings } from './cost-common';

export const COST002: Rule = {
  id: 'COST002',
  title: 'Route with no guard sends email, SMS or WhatsApp',
  severity: 'high',
  category: 'cost',
  pack: 'universal',
  docs: {
    why: 'Open message senders are abused to spam (your domain gets blocklisted) and to pump SMS costs (toll fraud). OTP senders are the classic target.',
    fix: 'Rate limit per destination and per IP, add Turnstile on public forms, and send only to verified or fixed recipients.',
    verify: 'Submit the form 20 times quickly to the same number or address: later sends are refused.',
    bad: "app.post('/api/otp', async c => sendSms((await c.req.json()).phone, code))",
    good: "if (!(await env.OTP_LIMIT.limit({ key: phone })).success) return c.json({ error: 'wait' }, 429)",
    refs: [
      'https://developers.cloudflare.com/turnstile/',
      'https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/',
    ],
  },
  review: {
    question: 'Can an anonymous caller make the app send messages to any address or number, repeatedly?',
    confirm_if: 'no limit or challenge applies',
    dismiss_if: 'recipients are fixed (for example, the owner) and a limit exists, or a WAF rule covers the path',
  },
  run(ctx, p, env) {
    return costFindings(
      ctx,
      p,
      env.routes,
      'COST002',
      r => r.effects.filter(e => e === 'email' || e === 'sms'),
      'sends',
    );
  },
};
