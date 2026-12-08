# DATA003: Upload accepted with no size or type limit

Severity: medium · Category: data · Pack: universal · Reports: review questions

## Why it matters

Without limits, callers can store huge files (cost, quota) or dangerous types (HTML, SVG, executables) in your storage.

## How to fix

Check file.size against a maximum and the type against an allowlist before storing.

## How to verify

```
Upload a file over the limit and a .html file: both are refused.
```

## Bad

```
const f = (await c.req.formData()).get('file'); await env.BUCKET.put(key, f)
```

## Good

```
if (f.size > 5_000_000 || !ALLOWED.has(f.type)) return c.json({ error: 'file' }, 400)
```

## Review question

Is the uploaded file's size and type checked before it is stored?

- Confirm if: neither is checked
- Dismiss if: both are checked (here or in a helper)

## References

- https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html

Check it: `security-preflight scan --only DATA003`
