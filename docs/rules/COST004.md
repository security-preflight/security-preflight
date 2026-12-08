# COST004: AI call with caller-controlled input and no size or token cap

Severity: low · Category: cost · Pack: universal · Reports: review questions

## Why it matters

Without caps, one request can send a huge prompt or ask for a very long answer, and the bill scales with it.

## How to fix

Truncate caller text to a maximum length and set max_tokens (or the provider's equivalent) on every call.

## How to verify

```
Send a 1 MB prompt: the server truncates or refuses it, and answers are bounded.
```

## Bad

```
await env.AI.run('@cf/meta/llama-3-8b-instruct', { prompt: body.text })
```

## Good

```
await env.AI.run(model, { prompt: String(body.text).slice(0, 4000), max_tokens: 512 })
```

Check it: `security-preflight scan --only COST004`
