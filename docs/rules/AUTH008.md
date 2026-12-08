# AUTH008: Operational route reachable over HTTP without a secret

Severity: high · Category: auth · Pack: universal · Reports: review questions

## Why it matters

Cron triggers, seed, migrate, reset, debug, backup and export routes do heavy or destructive work. Without a secret anyone can run them, as often as they like.

## How to fix

Run scheduled work from the scheduled() handler (Cron Triggers), not a public route. If an HTTP trigger is needed, require a secret header compared in constant time, or put the path behind Cloudflare Access.

## How to verify

```
curl -s -o /dev/null -w '%{http_code}' -X POST <base><path>   # expect 401 or 404
```

## Bad

```
app.post('/api/cron/run', c => runAllJobs(c.env))
```

## Good

```
export default { scheduled(event, env, ctx) { ctx.waitUntil(runAllJobs(env)) } }
```

## Review question

Can anyone trigger this operational route without a secret?

- Confirm if: no check of a secret header, Access or a service binding runs first
- Dismiss if: a check outside this code protects it, or the route only reads harmless status. A valid dismissal names the protection, for example "Cloudflare Access policy on /api/cron/*"

## References

- https://developers.cloudflare.com/workers/configuration/cron-triggers/

Check it: `security-preflight scan --only AUTH008`
