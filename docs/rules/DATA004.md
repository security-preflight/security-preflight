# DATA004: Per-request data kept in module-level state

Severity: medium · Category: data · Pack: universal · Reports: confirmed findings and review questions

## Why it matters

Workers isolates (and warm serverless instances) serve many requests with the same module state. A module-level "current user" set by one request is read by another: one visitor sees another's data.

## How to fix

Keep per-request values in local variables or the request context (c.set / c.get in Hono). Module scope is only for constants and caches keyed by something safe.

## How to verify

```
Search for module-level let variables assigned inside handlers: none hold per-request data.
```

## Bad

```
let currentUser = null
app.use(async (c, next) => { currentUser = await getUser(c); await next() })
```

## Good

```
app.use(async (c, next) => { c.set('user', await getUser(c)); await next() })
```

## Review question

Does this module-level variable hold data about one request or user that another request can read?

- Confirm if: it holds a user, session, tenant or request value
- Dismiss if: it is a cache of shared data or the env bindings

## References

- https://developers.cloudflare.com/workers/reference/how-workers-works/#isolates

Check it: `security-preflight scan --only DATA004`
