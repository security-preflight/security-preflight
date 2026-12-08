import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { routeId } from '../../surface/index';
import { routeText } from '../helpers';

const SUCCESS_PATH =
  /\/(success|thank-?you|thanks|payment-?success|checkout\/(success|return|complete)|return|complete|confirm-?payment|paid|activate|upgrade\/(done|success))(\/|$)/i;
const SERVER_CHECK =
  /sessions\.retrieve|paymentIntents\.retrieve|api\.stripe\.com|query\/transaction|payment_status\s*===\s*['"`]paid|verify(Payment|Transaction|Receipt)|tran_ref|constructEvent|signature/i;

export const PAY004: Rule = {
  id: 'PAY004',
  title: 'Order or plan unlocked on the success redirect or a client call',
  severity: 'high',
  category: 'payments',
  pack: 'universal',
  docs: {
    why: 'The success URL can be opened without paying. If it marks the order paid or upgrades the plan, anyone can get the product for free.',
    fix: "Fulfil only from a verified webhook, or on the success page fetch the payment from the provider's API and check it is paid before changing anything.",
    verify: 'Open the success URL with an invalid session id: nothing is unlocked.',
    bad: "app.get('/checkout/success', async c => { await db.prepare('UPDATE users SET plan = ? WHERE id = ?').bind('pro', uid).run() })",
    good: "const s = await stripe.checkout.sessions.retrieve(id); if (s.payment_status !== 'paid') return c.redirect('/pricing')",
    refs: ['https://docs.stripe.com/checkout/fulfillment'],
  },
  review: {
    question: 'Does this route change an order or plan without confirming the payment with the provider?',
    confirm_if: 'it writes paid/plan state based only on the request',
    dismiss_if: 'it retrieves and checks the payment from the provider first, or only shows a page',
  },
  run(ctx, p, env) {
    const out: RawFinding[] = [];
    for (const r of env.routes) {
      if (!SUCCESS_PATH.test(r.path) || !r.effects.includes('db_write')) continue;
      const t = routeText(ctx, r);
      if (!/paid|plan|premium|pro\b|credits|subscription|status/i.test(t)) continue;
      if (SERVER_CHECK.test(t)) continue;
      out.push({
        rule: 'PAY004',
        project: p.root,
        file: r.file,
        line: r.line,
        evidence: `${r.method} ${r.path} writes payment state with no provider check seen`,
        anchor: `${r.method} ${r.path}`,
        status: 'needs_review',
        surface: [routeId(r)],
      });
    }
    return out;
  },
};
