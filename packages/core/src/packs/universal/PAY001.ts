import type { Rule } from '../types';
import type { RawFinding } from '../../context';
import { routeId } from '../../surface/index';
import { routeText, WEBHOOK_PATH } from '../helpers';

const PROVIDERS: Array<[string, RegExp]> = [
  ['Stripe', /stripe|checkout\.session|payment_intent|invoice\.paid|customer\.subscription/i],
  ['GitHub', /x-github-event|github/i],
  ['Shopify', /x-shopify|shopify/i],
  ['WooCommerce', /x-wc-webhook|woocommerce|\/woo/i],
  [
    'Meta / WhatsApp',
    /whatsapp|hub\.mode|hub\.challenge|graph\.facebook|instagram|\/meta\b|entry\?*\.\[?0|messaging_product/i,
  ],
  ['Telegram', /telegram|message\??\.chat|update_id/i],
  ['Twilio', /twilio|MessageSid|SmsSid/],
  ['Paddle', /paddle/i],
  ['Lemon Squeezy', /lemon.?squeezy|x-signature/i],
  ['Polar', /polar\.sh|\bpolar\b/i],
  ['Clerk / Svix', /svix|clerk/i],
  ['Resend', /resend/i],
  ['PayTabs', /paytabs|tran_ref|cart_id/i],
  ['Paymob', /paymob|obj\.success|hmac/i],
  ['Apple', /signedPayload|appstore|app store server/i],
  ['Google Play', /pubsub|purchaseToken/i],
];
const VERIFY =
  /verify\w*\(|(bad|invalid|wrong)[-_ ]?signature|constructEvent(Async)?|crypto\.subtle\.(verify|sign)|createHmac|['"`]HMAC['"`]|timingSafeEqual|webhooks?\.verify|new Webhook\(|\.verify\(|validateRequest|x-telegram-bot-api-secret-token|verify_?(webhook|signature)|verifySignature|checkSignature|signatureValid|hmacSha256|hmac_?sha|jwtVerify|verifyJws|x-hub-signature|stripe-signature|webhook-signature|svix-signature|x-shopify-hmac|x-wc-webhook-signature|x-twilio-signature|secret_?token|WEBHOOK_SECRET|HOOK_SECRET|hookSecret/i;

export const PAY001: Rule = {
  id: 'PAY001',
  title: 'Webhook handler with no signature verification',
  severity: 'high',
  category: 'payments',
  pack: 'universal',
  docs: {
    why: 'Webhook URLs are easy to find. Without checking the provider\'s signature, anyone can post a fake "payment succeeded" or "message received" event and the app acts on it.',
    fix: "Verify the signature header with the provider's signing secret over the raw body before parsing (Stripe: constructEventAsync; others: HMAC-SHA256 with timingSafeEqual). Reject on failure.",
    verify:
      "curl -s -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' -d '{}' <base><webhook path>   # expect 400 or 401",
    bad: "app.post('/api/stripe/webhook', async c => { const event = await c.req.json(); if (event.type === 'checkout.session.completed') markPaid(event) })",
    good: "const event = await stripe.webhooks.constructEventAsync(await c.req.text(), c.req.header('stripe-signature'), c.env.STRIPE_WEBHOOK_SECRET, undefined, Stripe.createSubtleCryptoProvider())",
    refs: [
      'https://docs.stripe.com/webhooks#verify-events',
      'https://developers.facebook.com/docs/graph-api/webhooks/getting-started#validate-payloads',
    ],
  },
  review: {
    question: "Does this webhook check the provider's signature (or a secret token) before acting on the payload?",
    confirm_if: 'the payload is trusted with no signature or secret check',
    dismiss_if: 'a signature or shared-secret check runs first (possibly in a helper or middleware)',
  },
  run(ctx, p, env) {
    const out: RawFinding[] = [];
    for (const r of env.routes) {
      if (/^(GET|HEAD|OPTIONS)$/.test(r.method)) continue;
      const t = routeText(ctx, r);
      const pathHook =
        /webhook|\/hooks?(\/|$)|\/ipn(\/|$)|\/notify(\/|$)|\/(stripe|paytabs|paymob|paddle|lemon-?squeezy|polar|shopify|woocommerce|twilio|telegram|whatsapp|svix)(\/(events?|callback))?\/?$/i.test(
          r.path,
        );
      void WEBHOOK_PATH;
      if (!pathHook) continue;
      if (!/json\(\)|text\(\)|formData\(\)|parseBody\(|arrayBuffer\(\)/.test(t)) continue;
      if (r.guard.kinds.includes('signature') || r.guard.kinds.includes('api_key')) continue;
      const provider = PROVIDERS.find(([, re]) => re.test(r.path) || re.test(t.slice(0, 8000)))?.[0] ?? null;
      const fileText = ctx.text(r.handler?.file ?? r.file) ?? '';
      if (VERIFY.test(t)) continue;
      const fileVerify = VERIFY.test(fileText);
      const status = provider && !fileVerify ? 'confirmed' : 'needs_review';
      out.push({
        rule: 'PAY001',
        project: p.root,
        file: r.file,
        line: r.line,
        evidence: `${r.method} ${r.path}${provider ? ` (${provider})` : ''}: payload used with no signature check seen`,
        anchor: `${r.method} ${r.path}`,
        status,
        surface: [routeId(r)],
        title: provider ? `${provider} webhook ${r.path} does not verify the signature` : undefined,
      });
    }
    return out;
  },
};
