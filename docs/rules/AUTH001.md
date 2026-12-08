# AUTH001: User identity is read from a header the caller controls

Severity: high · Category: auth · Pack: universal · Reports: review questions

## Why it matters

Anyone can send this header with any value. If the app decides who the caller is from it, any visitor can act as any user, including an admin.

## How to fix

Take the user from a verified session cookie or a signed token checked on the server. Use the id inside the verified session, never a header the browser sets.

1. Issue a session (random token stored server-side, or a signed JWT) at login.
2. In the guard, verify the session and load the user from it.
3. Remove every read of the identity header.

## How to verify

```
curl -s -o /dev/null -w '%{http_code}' -H 'X-User-ID: 1' <base>/<admin route>   # expect 401
```

## Bad

```
const userId = c.req.header('X-User-ID'); if (!userId) return c.json({ error: 'Unauthorized' }, 401)
```

## Good

```
const session = await getSession(c); if (!session) return c.json({ error: "Unauthorized" }, 401); const userId = session.userId
```

## Review question

Is this header set by a trusted proxy that strips the caller's copy, or is it sent by the browser or app?

- Confirm if: the browser, the app or any caller sets it, and access decisions depend on it
- Dismiss if: a gateway in front of the Worker removes the incoming header and sets it after verifying a session. A valid dismissal names it, for example "set by our API gateway after a session check; the Worker is reachable only through a service binding"

## References

- https://owasp.org/Top10/A01_2021-Broken_Access_Control/

Check it: `security-preflight scan --only AUTH001`
