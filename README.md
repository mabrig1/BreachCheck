# MABRIG BreachCheck v2

Email breach checks now work without a paid API key. The previous static deployment returned 404 for `/api/check`; its Node-only backend also required an enabled HIBP subscription. This release provides both a static-compatible free path and Cloudflare Pages Functions.

## Run and deploy

Node.js 22+; no npm dependencies.

```sh
npm test
npm start
```

### Cloudflare Workers (the current production host)

The existing `breachcheck` Workers Builds GitHub integration deploys `main`. `wrangler.jsonc` defines `worker.js` and the `public` assets directory. API requests invoke the Worker; other requests serve static assets. Build with `npm run build` and deploy with `npx wrangler deploy`. The app uses no paid API key by default. Confirm `/api/status` returns version `2.0.0` with `proxyAvailable:true`.

### Cloudflare Pages (alternative deployment)

Use `wrangler.pages.jsonc` as the Pages configuration instead of the Workers configuration. For a Pages Git integration, rename that file to `wrangler.jsonc` on its deployment branch, select build command `npm run build` and output directory `public`. Keep the `functions` directory at the repository root. The Pages Function serves `/api/status`, `/api/check`, and `/api/catalogue`. No secret is required for XposedOrNot, LeakCheck Public, or Pwned Passwords.

A Git-integrated Pages deployment or Wrangler deployment is required for Functions. Drag-and-drop of `public` alone only enables the static features. Confirm `/api/status` returns JSON with `proxyAvailable:true` after deploying. Do not publish the repository root as static files.

### Static hosting

Publish the contents of `public`. Free email checks call XposedOrNot directly and the password checker uses Pwned Passwords directly. This works without `/api/check`. LeakCheck fallback and server memory caching are disabled until the backend is detected: LeakCheck's public endpoint did not return a browser CORS header during verification.

### Optional HIBP subscription

Set `HIBP_API_KEY` as a server-side secret and `ENABLE_LIVE_LOOKUP=true`. For Node, use `node --env-file=.env server.mjs`. For Pages, configure production environment variables and redeploy. Never put an API key in HTML/JavaScript. HIBP is an explicit provider choice, not a silent fallback.

## Lookup flow

1. The visitor confirms they own or are authorized to check the email.
2. When `/api/status` confirms the proxy, the browser POSTs to `/api/check`; otherwise the free XposedOrNot request is made directly from the browser.
3. XposedOrNot is queried with `details=true` for breach names and data categories.
4. Only if the visitor opted in and XposedOrNot returns HTTP 429, the server makes one LeakCheck Public request using the documented first 24 hex characters of SHA-256(email). That hash is still an identifier, not guaranteed anonymity.
5. The result names its actual provider. LeakCheck fields are shown as an aggregate across matching sources, never falsely attached to every individual incident.

## Cache and limits

Optional one-hour in-memory caching stores projected results, not raw email addresses. Keys use a nonextractable, randomly generated per-process HMAC-SHA-256 key. Cache entries are limited to 200 and expire within one hour (or sooner if the process/isolate is evicted). Failed requests are never cached. Fallback permission is part of the cache key.

This is not a durable or distributed cache. Serverless instances can each make upstream requests. The proxy's visitors can share a provider-facing IP; a proxy does not eliminate upstream quotas. The app's in-memory limiter permits 3 requests/minute per client and 10/minute per instance. For high traffic, add a coordinated limiter/cache and a suitable commercial plan; do not rotate IPs to evade limits.

## Password checks

Web Crypto calculates SHA-1 locally, only on submit. Only five hexadecimal hash characters are sent to Pwned Passwords with `Add-Padding:true`. The suffix is compared locally. The input is immediately cleared. There is no password backend endpoint, database, analytics, or browser persistence. The full password/hash is never sent by this checker. A no-match result does not mean a password is strong.

## Validation

`npm test` covers strict provider response parsing, the upstream XON failure/404 distinction, no-match handling, opt-in 429 fallback, aggregate LeakCheck fields, hash-only requests, cache isolation, rate limits, consent, origin checks, optional HIBP, Pages routing and Node HTTP responses. `npm run build` checks JavaScript syntax.

See [API providers and source references](docs/API_PROVIDERS.md). This is an independent project; provider datasets are not included in these repositories.
