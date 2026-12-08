# AUTH010: Login, OTP, reset or invite endpoint with no rate limit or challenge

Severity: medium · Category: auth · Pack: universal · Reports: review questions

## Why it matters

Without a limit, an attacker can try passwords or codes as fast as the Worker answers, and can make the app send messages to anyone.

## How to fix

Add a rate limit per IP and per account (the Workers rate limiting binding) or a Turnstile challenge, and lock out after repeated failures.

## How to verify

```
Send 30 quick requests with wrong codes: later ones are refused (429) or need a challenge.
```

## Bad

```
app.post('/api/login', async c => checkPassword(await c.req.json()))
```

## Good

```
const { success } = await c.env.LOGIN_LIMIT.limit({ key: ip }); if (!success) return c.json({ error: 'slow down' }, 429)
```

## Review question

Is there any limit on how often this endpoint can be called for one account or IP?

- Confirm if: nothing counts attempts, and no challenge or WAF rate limit covers this path
- Dismiss if: a WAF rate-limit rule, Turnstile or an attempt counter exists outside this handler

## References

- https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/
- https://developers.cloudflare.com/turnstile/

Check it: `security-preflight scan --only AUTH010`
