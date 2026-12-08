# AUTH005: Passwords stored or compared in plain text or with a fast hash

Severity: high · Category: auth · Pack: universal · Reports: review questions

## Why it matters

A database leak then reveals every password directly, or after a quick brute force of MD5/SHA hashes. People reuse passwords, so the damage spreads to other sites.

## How to fix

Store a slow, salted hash: PBKDF2 (crypto.subtle, 100k+ iterations, random salt) on Workers, or bcrypt/argon2 on Node. Compare hashes, never plain values.

## How to verify

```
Look at a stored password in the database: it is a salted hash string, not the password.
```

## Bad

```
if (row.password === body.password) …
```

## Good

```
const ok = await verifyPbkdf2(body.password, row.password_hash)
```

## Review question

Is a password compared or stored without a slow salted hash?

- Confirm if: the value compared or stored is the password itself or an MD5/SHA digest of it
- Dismiss if: the compared values are slow salted hashes, or this is not a user password

## References

- https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html

Check it: `security-preflight scan --only AUTH005`
