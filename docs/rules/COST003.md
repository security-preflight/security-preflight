# COST003: Route with no guard starts paid automation

Severity: medium · Category: cost · Pack: universal · Reports: review questions

## Why it matters

Scraping runs (Apify, scraping APIs), browser rendering and media generation cost money per call. An open route lets anyone run them.

## How to fix

Require a login or a secret, add a rate limit, and queue expensive jobs with a per-account quota.

## How to verify

```
Call the route without a login: it refuses.
```

## Bad

```
app.post('/api/scrape', async c => fetch(`https://api.apify.com/v2/acts/x/runs?token=${c.env.APIFY_TOKEN}`, { method: 'POST' }))
```

## Good

```
app.post('/api/scrape', requireAdmin, async c => …)
```

## Review question

Can an anonymous caller start this paid job?

- Confirm if: no login, secret or limit protects it
- Dismiss if: a check outside this code protects it

Check it: `security-preflight scan --only COST003`
