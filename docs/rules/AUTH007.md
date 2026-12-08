# AUTH007: Session cookie set without HttpOnly, Secure or SameSite

Severity: medium · Category: auth · Pack: universal · Reports: confirmed findings

## Why it matters

Without HttpOnly any script on the page (including injected script) can read the session. Without Secure it can travel over plain HTTP. Without SameSite other sites can send it along with forged requests.

## How to fix

Set the session cookie with HttpOnly; Secure; SameSite=Lax (or Strict) and a Path.

## How to verify

```
curl -si <base>/login … | grep -i set-cookie   # shows HttpOnly; Secure; SameSite
```

## Bad

```
headers.set('Set-Cookie', `session=${token}; Path=/`)
```

## Good

```
headers.set('Set-Cookie', `session=${token}; Path=/; HttpOnly; Secure; SameSite=Lax`)
```

## References

- https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies#security

Check it: `security-preflight scan --only AUTH007`
