# AUTH004: Secret compared with == or === (not constant time)

Severity: medium · Category: auth · Pack: universal · Reports: confirmed findings

## Why it matters

String equality stops at the first different character, so response timing leaks how much of a guess was right. Over many requests a token can be recovered.

## How to fix

Hash both values (SHA-256) and compare with crypto.subtle.timingSafeEqual, which needs equal lengths.

## How to verify

```
Read the comparison: it uses timingSafeEqual on two digests of equal length.
```

## Bad

```
if (request.headers.get('x-api-key') !== env.API_KEY) return new Response('no', { status: 401 })
```

## Good

```
const [a, b] = await Promise.all([sha256(given), sha256(env.API_KEY)]); if (!crypto.subtle.timingSafeEqual(a, b)) return deny()
```

## References

- https://developers.cloudflare.com/workers/examples/protect-against-timing-attacks/

Check it: `security-preflight scan --only AUTH004`
