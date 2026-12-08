# AUTH002: Sensitive route with no guard found

Severity: high · Category: auth · Pack: universal · Reports: review questions

## Why it matters

The route changes data or is an admin route, and no check of who is calling runs before its code. Anyone who finds the URL can use it.

## How to fix

Put the route behind the auth middleware (or an early return when the session is missing), and check the caller may act on this record.

1. Register the auth middleware for this path before the route, or add an early 401 return.
2. For admin routes also check the role from the verified session.

## How to verify

```
curl -s -o /dev/null -w '%{http_code}' -X <METHOD> <base><path>   # expect 401 or 403
```

## Bad

```
app.delete('/api/admin/users/:id', async c => { await c.env.DB.prepare('DELETE FROM users WHERE id = ?').bind(c.req.param('id')).run() })
```

## Good

```
app.use('/api/admin/*', requireAdmin)
app.delete('/api/admin/users/:id', …)
```

## Review question

Can a caller with no login reach this route and change data?

- Confirm if: no check runs before the handler (middleware, Cloudflare Access or a gateway included)
- Dismiss if: a check outside this code protects it, or it is meant to be public. A valid dismissal names the protection, for example "protected by a Cloudflare Access policy on /api/superadmin/*" or "reachable only through a service binding"

## References

- https://owasp.org/Top10/A01_2021-Broken_Access_Control/

Check it: `security-preflight scan --only AUTH002`
