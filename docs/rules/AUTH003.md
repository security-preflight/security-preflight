# AUTH003: JWT used without verifying its signature

Severity: critical · Category: auth · Pack: universal · Reports: confirmed findings and review questions

## Why it matters

Decoding a JWT only reads it. Anyone can write a token with any user id or role; without checking the signature the server believes it.

## How to fix

Verify the token with the signing key or the issuer's JWKS (jose jwtVerify, or crypto.subtle.verify) and pin the algorithm. Reject on any error.

## How to verify

```
Send a token with a changed payload and the old signature: the route must answer 401.
```

## Bad

```
const payload = JSON.parse(atob(token.split('.')[1])); if (payload.role === 'admin') …
```

## Good

```
const { payload } = await jwtVerify(token, key, { algorithms: ['HS256'] })
```

## Review question

Is this decoded payload used to decide who the caller is, with no signature check before it?

- Confirm if: the payload drives access and no verify call runs on the same token first
- Dismiss if: the token was verified earlier in the same flow, or the payload is only displayed

## References

- https://datatracker.ietf.org/doc/html/rfc8725

Check it: `security-preflight scan --only AUTH003`
