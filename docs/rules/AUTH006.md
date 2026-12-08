# AUTH006: Math.random() or a timestamp used to make a security token

Severity: high · Category: auth · Pack: universal · Reports: confirmed findings

## Why it matters

Math.random() and Date.now() are predictable. Tokens, OTPs, session ids and reset codes made from them can be guessed.

## How to fix

Use crypto.getRandomValues() or crypto.randomUUID() for anything that grants access.

## How to verify

```
Read the token generator: it uses crypto.getRandomValues or crypto.randomUUID.
```

## Bad

```
const otp = Math.floor(100000 + Math.random() * 900000)
```

## Good

```
const otp = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1_000_000).padStart(6, "0")
```

## References

- https://developer.mozilla.org/en-US/docs/Web/API/Crypto/getRandomValues

Check it: `security-preflight scan --only AUTH006`
