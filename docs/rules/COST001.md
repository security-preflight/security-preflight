# COST001: Route with no guard calls a paid AI API

Severity: high · Category: cost · Pack: universal · Reports: review questions

## Why it matters

Anyone who finds the URL can call it in a loop and spend your AI credit, or use your key as a free model proxy.

## How to fix

Require a login or a signed token for the route, add a per-user and per-IP rate limit (Workers rate limiting binding) or Turnstile, and cap input size and output tokens.

## How to verify

```
Call the route 50 times quickly without a login: it refuses (401 or 429).
```

## Bad

```
app.post('/api/chat', async c => c.json(await openai.chat.completions.create({ messages: (await c.req.json()).messages })))
```

## Good

```
app.post('/api/chat', requireUser, rateLimit, async c => …)
```

## Review question

Can an anonymous caller trigger this AI call repeatedly?

- Confirm if: no login, signed token, rate limit or challenge protects it
- Dismiss if: a limit exists outside this code (WAF rate-limit rule, AI Gateway limit) or the call is cached per input

## References

- https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/
- https://developers.cloudflare.com/ai-gateway/configuration/rate-limiting/

Check it: `security-preflight scan --only COST001`
