# DATA002: Storage key built from request input with no per-user prefix

Severity: medium · Category: data · Pack: universal · Reports: review questions

## Why it matters

When the caller chooses the whole key, they can read or overwrite other users' objects (another user's avatar, invoice or session).

## How to fix

Build keys on the server: a fixed prefix plus the verified user or tenant id plus a random or validated name.

## How to verify

```
Request or upload with another user's key: the server must refuse or use a different key.
```

## Bad

```
await env.BUCKET.put(c.req.param('key'), body)
```

## Good

```
await env.BUCKET.put(`u/${session.userId}/${crypto.randomUUID()}.jpg`, body)
```

## Review question

Can a caller choose a key that belongs to someone else?

- Confirm if: the key is the caller's text, unprefixed and unchecked
- Dismiss if: the key is validated against a pattern tied to the caller, or the bucket holds only public files

## References

- https://developers.cloudflare.com/r2/api/workers/workers-api-reference/

Check it: `security-preflight scan --only DATA002`
