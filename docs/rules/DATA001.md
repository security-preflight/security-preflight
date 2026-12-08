# DATA001: Record accessed by an id from the request with no owner condition (IDOR)

Severity: high · Category: data · Pack: universal · Reports: review questions

## Why it matters

A logged-in user can change the id in the URL and read or change someone else's record, because the query only filters by that id.

## How to fix

Add the owner or tenant condition from the verified session to the query: WHERE id = ? AND user_id = ?.

## How to verify

```
Log in as user A and request user B's record id: expect 404 or 403.
```

## Bad

```
db.prepare('DELETE FROM bookings WHERE id = ?').bind(c.req.param('id'))
```

## Good

```
db.prepare('DELETE FROM bookings WHERE id = ? AND user_id = ?').bind(c.req.param('id'), session.userId)
```

## Review question

Is ownership checked somewhere before this query (a previous lookup, a scope helper), or can any logged-in user reach any id?

- Confirm if: nothing ties the id to the caller
- Dismiss if: a prior query or helper checks the caller owns the record, or the records are not private

## References

- https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html

Check it: `security-preflight scan --only DATA001`
