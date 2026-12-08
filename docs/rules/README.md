# Security Preflight rules

Generated from the rule definitions by `npm run docs`. Do not edit by hand.

| Id | Severity | Pack | Title |
|---|---|---|---|
| [SEC001](SEC001.md) | critical | universal | Hardcoded secret in source or config |
| [SEC002](SEC002.md) | high | universal | Secret with a hardcoded fallback value |
| [SEC003](SEC003.md) | critical | universal | Secret reachable by the browser |
| [SEC004](SEC004.md) | high | universal | Secret file tracked by git or not ignored |
| [SEC005](SEC005.md) | critical | universal | Environment or secrets returned to callers |
| [SEC006](SEC006.md) | medium | universal | Secrets written to logs |
| [AUTH001](AUTH001.md) | high | universal | User identity is read from a header the caller controls |
| [AUTH002](AUTH002.md) | high | universal | Sensitive route with no guard found |
| [AUTH003](AUTH003.md) | critical | universal | JWT used without verifying its signature |
| [AUTH004](AUTH004.md) | medium | universal | Secret compared with == or === (not constant time) |
| [AUTH005](AUTH005.md) | high | universal | Passwords stored or compared in plain text or with a fast hash |
| [AUTH006](AUTH006.md) | high | universal | Math.random() or a timestamp used to make a security token |
| [AUTH007](AUTH007.md) | medium | universal | Session cookie set without HttpOnly, Secure or SameSite |
| [AUTH008](AUTH008.md) | high | universal | Operational route reachable over HTTP without a secret |
| [AUTH009](AUTH009.md) | critical | universal | Hardcoded credential compared in code |
| [AUTH010](AUTH010.md) | medium | universal | Login, OTP, reset or invite endpoint with no rate limit or challenge |
| [AUTH011](AUTH011.md) | medium | universal | A device or install id is the only identity |
| [INJ001](INJ001.md) | high | universal | SQL built from request input |
| [INJ002](INJ002.md) | medium | universal | HTML built from request data without escaping |
| [INJ003](INJ003.md) | medium | universal | Redirect to a URL taken from the request |
| [INJ004](INJ004.md) | medium | universal | Server fetches a URL the caller supplies (SSRF, open proxy) |
| [INJ005](INJ005.md) | high | universal | Shell command or file path built from request input |
| [INJ006](INJ006.md) | high | universal | Request body written whole into the database (mass assignment) |
| [INJ007](INJ007.md) | high | universal | SQL built from a value the scan could not trace, on a route with no guard (experimental) |
| [WEB001](WEB001.md) | high | universal | CORS allows any origin together with credentials |
| [WEB002](WEB002.md) | medium | universal | CORS wildcard on routes that need a login (experimental) |
| [WEB003](WEB003.md) | low | universal | Error details returned to callers |
| [WEB004](WEB004.md) | medium | universal | Uploaded files served from the app origin with the uploader's content type |
| [WEB005](WEB005.md) | medium | universal | WebSocket upgrade with no origin or auth check |
| [DATA001](DATA001.md) | high | universal | Record accessed by an id from the request with no owner condition (IDOR) |
| [DATA002](DATA002.md) | medium | universal | Storage key built from request input with no per-user prefix |
| [DATA003](DATA003.md) | medium | universal | Upload accepted with no size or type limit |
| [DATA004](DATA004.md) | medium | universal | Per-request data kept in module-level state |
| [DATA005](DATA005.md) | low | universal | Public list endpoint with an unbounded query |
| [PAY001](PAY001.md) | high | universal | Webhook handler with no signature verification |
| [PAY002](PAY002.md) | medium | universal | Stripe webhook verified the wrong way for the runtime |
| [PAY003](PAY003.md) | high | universal | Price, amount or plan taken from the client |
| [PAY004](PAY004.md) | high | universal | Order or plan unlocked on the success redirect or a client call |
| [COST001](COST001.md) | high | universal | Route with no guard calls a paid AI API |
| [COST002](COST002.md) | high | universal | Route with no guard sends email, SMS or WhatsApp |
| [COST003](COST003.md) | medium | universal | Route with no guard starts paid automation |
| [COST004](COST004.md) | low | universal | AI call with caller-controlled input and no size or token cap |
| [AI001](AI001.md) | high | universal | Model tool calls that change data run with no server-side check of the caller (experimental) |
| [AI002](AI002.md) | medium | universal | Untrusted text placed in a prompt for a model that has tools (experimental) |
| [AI003](AI003.md) | medium | universal | AI provider called from the browser (key or system prompt shipped to clients) |
| [CF001](CF001.md) | critical | cloudflare | Secret in wrangler vars |
| [CF002](CF002.md) | medium | cloudflare | App reachable on workers.dev or preview URLs as well as its custom domain |
| [CF003](CF003.md) | high | cloudflare | Assets directory publishes files it should not |
| [CF004](CF004.md) | high | cloudflare | Cloudflare Access identity headers trusted without validating the Access token |
| [CF005](CF005.md) | medium | cloudflare | Protected pages or data files inside the assets directory |
| [CF006](CF006.md) | medium | cloudflare | An environment lacks bindings or vars that the top level defines |
| [CF007](CF007.md) | low | cloudflare | compatibility_date missing or older than 18 months |
| [CF008](CF008.md) | low | cloudflare | Production D1, KV or R2 resource also bound in a preview or dev environment |
| [CF009](CF009.md) | medium | cloudflare | Client IP taken from X-Forwarded-For |
| [CF010](CF010.md) | medium | cloudflare | Durable Object addressed by a name from the request with no access check |
| [CF011](CF011.md) | medium | cloudflare | Public R2 bucket that also stores private uploads (experimental) |
| [CF012](CF012.md) | low | cloudflare | Sessions, OTPs or reset tokens stored in KV with no expiry |
| [CF013](CF013.md) | medium | cloudflare | send_email binding with unrestricted destinations used by a route with no guard |
| [CF014](CF014.md) | medium | cloudflare | D1 query on a public route filters on columns with no index (experimental) |
| [CF015](CF015.md) | info | cloudflare | Workers Logs enabled while secrets may be logged |
| [DEP001](DEP001.md) | critical | deps | Dependency does not exist on the public registry |
| [DEP002](DEP002.md) | critical | deps | Known malicious package |
| [DEP003](DEP003.md) | high | deps | Known vulnerability in the installed version |
| [DEP004](DEP004.md) | medium | deps | Very new package or version |
| [DEP005](DEP005.md) | high | deps | Possible typosquat of a popular package |
| [DEP006](DEP006.md) | medium | deps | Install scripts in a new or little-used package |
| [DEP007](DEP007.md) | low | deps | Unpinned or unverifiable dependencies |
| [DEP008](DEP008.md) | low | deps | Deprecated or withdrawn package version |
| [DEP009](DEP009.md) | high | deps | Dependency confusion: internal name unclaimed on the public registry |
| [DEP010](DEP010.md) | critical | deps | Scoped package that does not exist |
| [DEP011](DEP011.md) | high | deps | Package named after a well-known tool from another project |
