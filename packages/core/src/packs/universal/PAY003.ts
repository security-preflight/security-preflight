import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { serverFiles, lineOf, classify } from '../helpers';

const MONEY_KEY =
  /^(amount|unit_amount|unitAmount|price|total|subtotal|discount|discount_amount|cart_total|tran_amount|amount_cents|amountCents|plan|price_id|priceId)$/;

export const PAY003: Rule = {
  id: 'PAY003',
  title: 'Price, amount or plan taken from the client',
  severity: 'high',
  category: 'payments',
  pack: 'universal',
  docs: {
    why: 'The browser can send any number. If the charge or order uses the amount the client sent, a customer can pay 1 cent for anything.',
    fix: 'Look the price up on the server from the product or plan id (database or Stripe price id), and compute totals server-side.',
    verify: 'Send the checkout request with amount 1: the charge still uses the real price.',
    bad: 'stripe.checkout.sessions.create({ line_items: [{ price_data: { unit_amount: body.amount, … } }] })',
    good: "const price = PRICES[body.planId]; if (!price) return c.json({ error: 'plan' }, 400)",
    refs: [],
  },
  review: {
    question: 'Is the charged amount or plan taken from the request instead of looked up on the server?',
    confirm_if: 'the request value is charged or stored as the price',
    dismiss_if: 'the value is only an id used to look up the price server-side',
  },
  run(ctx, p) {
    const out: RawFinding[] = [];
    for (const { file, model } of serverFiles(ctx, p)) {
      const text = ctx.text(file) ?? '';
      if (!/stripe|checkout|paytabs|paymob|payment|invoice|charge|order/i.test(text)) continue;
      for (const pr of model.props) {
        if (!MONEY_KEY.test(pr.key)) continue;
        if (/^(plan|price_id|priceId)$/.test(pr.key) && !/unit_amount|amount/.test(text)) continue;
        if (classify(model, pr.value, pr.fnId) !== 'tainted') continue;
        if (/^(plan|price_id|priceId)$/.test(pr.key)) continue; // ids are fine when looked up; amounts are the risk
        const fn = model.functions[pr.fnId - 1];
        const fnText = fn ? text.slice(fn.start, fn.end) : '';
        if (!/stripe|checkout|session|charge|payment|order|invoice|paytabs|paymob/i.test(fnText)) continue;
        out.push({
          rule: 'PAY003',
          project: p.root,
          file,
          line: pr.line,
          evidence: lineOf(ctx, file, pr.line),
          anchor: pr.key + ':' + pr.value.text.slice(0, 40),
          status: 'needs_review',
        });
      }
    }
    return out;
  },
};
