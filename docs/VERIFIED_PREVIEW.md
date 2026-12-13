# Verified XON preview (do not merge before staging)
This branch requires mailbox ownership proof for the Worker email lookup. The original v2 README describes legacy Node/Pages/static modes; do not deploy those modes for this security release. The preview intentionally disables LeakCheck fallback, HIBP email lookup and result caching until provider authorization is confirmed. Password checks remain local. XON is keyless; Resend and Turnstile require separate credentials.

## Stage
Use a separate Cloudflare Worker name (e.g. breachcheck-verified-preview), not the production Worker. Create a Turnstile widget for the exact preview hostname and configure a verified sending domain in Resend. Set ALLOWED_HOSTS to the exact preview hostname, TURNSTILE_SITE_KEY to the public sitekey, VERIFY_FROM to the verified sender, and put TURNSTILE_SECRET_KEY, RESEND_API_KEY, VERIFY_HMAC_SECRET (32+ random characters) in Worker secrets. Do not put secrets in source control. Deploy using a separate staging Wrangler config/name with the same assets, DO and migration settings. Never run wrangler deploy with the production config before acceptance. Keep Worker logging off and review third-party data retention. The app has no raw email persistence, but Resend and XON receive the email and may retain it under their policies.

## Test gate
Run npm test, npm run build, node --check lib/verification.mjs and npx wrangler deploy --dry-run with staging config. On the preview URL, verify status shows ownershipRequired and verificationReady, use your own mailbox, complete Turnstile, get code, submit once, then test wrong/expired/replayed code, wrong hostname, direct POST without code, 429 and provider failure. Never interpret a provider failure as safe. Confirm password checker and catalogue still work, and verify no raw email in persistent storage or logs. XON free tier is personal/low volume (2/sec,25/hour,100/day per IP); obtain provider authorization for public production before merging. Preview uses conservative singleton rolling 20/hour,80/day checks, one/second; upstream shared-IP quotas can still apply.

## Links
https://developers.cloudflare.com/turnstile/get-started/
https://resend.com/domains
https://resend.com/api-keys
https://xposedornot.com/api_doc
