import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf } from '../helpers';

export const PAY002: Rule = {
  id: 'PAY002',
  title: 'Stripe webhook verified the wrong way for the runtime',
  severity: 'medium',
  category: 'payments',
  pack: 'universal',
  docs: {
    why: 'On Workers and edge runtimes the synchronous constructEvent fails (no Node crypto), and code often falls back to skipping the check. Parsing the body as JSON first breaks the signature, which is computed over the raw text.',
    fix: 'Read the raw body with request.text() and call stripe.webhooks.constructEventAsync(body, sig, secret, undefined, Stripe.createSubtleCryptoProvider()).',
    verify:
      'Send a test event with the Stripe CLI (stripe trigger) to a dev URL: it verifies; a modified body is rejected.',
    bad: 'const event = stripe.webhooks.constructEvent(JSON.stringify(await req.json()), sig, secret)',
    good: 'const event = await stripe.webhooks.constructEventAsync(await req.text(), sig, secret, undefined, Stripe.createSubtleCryptoProvider())',
    refs: ['https://docs.stripe.com/webhooks#verify-events', 'https://github.com/stripe/stripe-node#webhook-signing'],
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    const edge = p.packs.includes('cloudflare');
    for (const { file, model } of serverFiles(ctx, p)) {
      for (const c of model.calls) {
        if (!/webhooks\.constructEvent(Async)?$/.test(c.callee)) continue;
        const sync = /constructEvent$/.test(c.callee);
        const body = c.args[0];
        const parsedFirst =
          body &&
          (/JSON\.stringify|\.json\(\)/.test(body.text) ||
            (body.k === 'id' && model.vars.some(v => v.name === body.name && /\.json\(\)/.test(v.init?.text ?? ''))));
        if (sync && edge)
          out.push({
            rule: 'PAY002',
            project: p.root,
            file,
            line: c.line,
            evidence: lineOf(ctx, file, c.line),
            anchor: 'sync',
            status: 'confirmed',
            title: 'Synchronous constructEvent on a Workers runtime (use constructEventAsync)',
          });
        if (parsedFirst)
          out.push({
            rule: 'PAY002',
            project: p.root,
            file,
            line: c.line,
            evidence: lineOf(ctx, file, c.line),
            anchor: 'parsed',
            status: 'confirmed',
            title: 'Webhook body parsed before signature verification (raw body required)',
          });
      }
    }
    return out;
  },
};
