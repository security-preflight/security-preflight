# AUTH011: A device or install id is the only identity

Severity: medium · Category: auth · Pack: universal · Reports: review questions

## Why it matters

The route reads or changes data that belongs to whoever sends this device id, and nothing else identifies the caller. Anyone who learns or guesses an id (from a log, a shared link, a screenshot, a short or sequential format) acts as that user.

## How to fix

Treat the id as a bearer secret: generate it on the device with at least 128 random bits (crypto.randomUUID()), never show it to other users or put it in links or logs, and compare it server-side. Better: issue a signed session token at first launch and send that instead.

1. Check how the app creates the id: random, at least 128 bits, created on the device.
2. Make sure the id never appears in URLs, logs, shared content or responses about other users.
3. Or replace it with a signed token issued by the server.

## How to verify

```
curl -s -H 'x-device-id: <another device id>' <base><route>   # must not return another user's data
```

## Bad

```
app.get('/api/saved', async c => { const d = c.req.header('x-device-id'); return c.json(await c.env.DB.prepare('SELECT * FROM saved WHERE device = ?').bind(d).all()) })
```

## Good

```
const d = c.req.header('x-device-id'); if (!d || !/^[0-9a-f-]{36}$/.test(d)) return c.json({ error: 'bad device' }, 400)   // random UUID v4 made on the device, never shown to others
```

## Review question

Is the device id random with at least 128 bits, created on the device, never shown to other users and never placed in links or logs?

- Confirm if: the id is short, sequential, derived from hardware, visible to other users, or appears in URLs or logs
- Dismiss if: it is a random UUID v4 (or longer) made on the device and kept private: then it works like a bearer secret. A valid dismissal says so, for example "crypto.randomUUID() on first launch, never displayed or logged"

## References

- https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/

Check it: `security-preflight scan --only AUTH011`
