import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { routeId } from '../../surface/index';
import { routeText, THROTTLE } from '../helpers';
import { OPS_PATH } from './AUTH008';

const FLOW =
  /\/(login|log-in|signin|sign-in|otp|verify-code|magic(-link)?|forgot|password|passcode|pin|2fa|mfa|request-code|send-code|verify|reset-password|password-reset|invite\/accept|accept-invite)(\/|$|-)|\/auth\/(reset|code|verify)/i;

export const AUTH010: Rule = {
  id: 'AUTH010',
  title: 'Login, OTP, reset or invite endpoint with no rate limit or challenge',
  severity: 'medium',
  category: 'auth',
  pack: 'universal',
  docs: {
    why: 'Without a limit, an attacker can try passwords or codes as fast as the Worker answers, and can make the app send messages to anyone.',
    fix: 'Add a rate limit per IP and per account (the Workers rate limiting binding) or a Turnstile challenge, and lock out after repeated failures.',
    verify: 'Send 30 quick requests with wrong codes: later ones are refused (429) or need a challenge.',
    bad: "app.post('/api/login', async c => checkPassword(await c.req.json()))",
    good: "const { success } = await c.env.LOGIN_LIMIT.limit({ key: ip }); if (!success) return c.json({ error: 'slow down' }, 429)",
    refs: [
      'https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/',
      'https://developers.cloudflare.com/turnstile/',
    ],
  },
  review: {
    question: 'Is there any limit on how often this endpoint can be called for one account or IP?',
    confirm_if: 'nothing counts attempts, and no challenge or WAF rate limit covers this path',
    dismiss_if: 'a WAF rate-limit rule, Turnstile or an attempt counter exists outside this handler',
  },
  run(ctx, p, env) {
    const out: RawFinding[] = [];
    for (const r of env.routes) {
      if (/^(GET|HEAD|OPTIONS)$/.test(r.method) || !FLOW.test(r.path)) continue;
      // invite or reset actions done by a logged-in user are not guessing targets
      if (r.guard.status !== 'none_found' && !r.guard.kinds.every(k => k === 'rate_limit' || k === 'challenge'))
        continue;
      if (r.guard.kinds.includes('rate_limit') || r.guard.kinds.includes('challenge')) continue;
      if (/logout|sign-?out/i.test(r.path) || OPS_PATH.test(r.path) || /\/admin\//.test(r.path)) continue;
      if (THROTTLE.test(routeText(ctx, r))) continue;
      out.push({
        rule: 'AUTH010',
        project: p.root,
        file: r.file,
        line: r.line,
        evidence: `${r.method} ${r.path}: no rate limit or challenge seen`,
        anchor: `${r.method} ${r.path}`,
        status: 'needs_review',
        surface: [routeId(r)],
      });
    }
    return out;
  },
};
