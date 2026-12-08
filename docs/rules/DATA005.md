# DATA005: Public list endpoint with an unbounded query

Severity: low · Category: data · Pack: universal · Reports: confirmed findings

## Why it matters

A public route that returns every row grows with your data: slow responses, high database read costs, and a free bulk export for scrapers.

## How to fix

Add LIMIT with a maximum page size and paginate (cursor or offset).

## How to verify

```
Call the route: the response holds at most the page size.
```

## Bad

```
app.get('/api/products', c => c.env.DB.prepare('SELECT * FROM products').all())
```

## Good

```
c.env.DB.prepare('SELECT * FROM products ORDER BY id LIMIT ?').bind(Math.min(limit, 50)).all()
```

## References

- https://developers.cloudflare.com/d1/platform/pricing/

Check it: `security-preflight scan --only DATA005`
