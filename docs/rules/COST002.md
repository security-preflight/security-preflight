# COST002: Route with no guard sends email, SMS or WhatsApp

Severity: high · Category: cost · Pack: universal · Reports: review questions

## Why it matters

Open message senders are abused to spam (your domain gets blocklisted) and to pump SMS costs (toll fraud). OTP senders are the classic target.

## How to fix

Rate limit per destination and per IP, add Turnstile on public forms, and send only to verified or fixed recipients.

## How to verify

```
Submit the form 20 times quickly to the same number or address: later sends are refused.
```

## Bad

```
app.post('/api/otp', async c => sendSms((await c.req.json()).phone, code))
```

## Good

```
if (!(await env.OTP_LIMIT.limit({ key: phone })).success) return c.json({ error: 'wait' }, 429)
```

## Review question

Can an anonymous caller make the app send messages to any address or number, repeatedly?

- Confirm if: no limit or challenge applies
- Dismiss if: recipients are fixed (for example, the owner) and a limit exists, or a WAF rule covers the path

## References

- https://developers.cloudflare.com/turnstile/
- https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/

Check it: `security-preflight scan --only COST002`
