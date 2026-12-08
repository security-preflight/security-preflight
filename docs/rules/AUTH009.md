# AUTH009: Hardcoded credential compared in code

Severity: critical · Category: auth · Pack: universal · Reports: confirmed findings

## Why it matters

A password, PIN or key written in the code is known to everyone who sees the code, a build or a backup, and it cannot be rotated without a deploy.

## How to fix

Store credentials hashed in the database or as a secret (wrangler secret put) and compare in constant time.

## How to verify

```
Search the code for the old literal: it is gone, and the login uses a stored hash or a secret.
```

## Bad

```
if (body.username === 'admin' && body.password === 'Hotel2024!') …
```

## Good

```
if (await verifyPassword(body.password, user.password_hash)) …
```

Check it: `security-preflight scan --only AUTH009`
