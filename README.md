# MABRIG BreachCheck

A portable reconstruction of the private MABRIG BreachCheck preview, not its exact source export. Original preview: https://mabrig-breachcheck.mabrig.chatgpt.site

## Run

Requires Node.js 22 or newer. No external npm dependencies.

```sh
npm test
npm start
```

Open http://localhost:3000. The fictional sample report works without credentials. The public breach catalogue retrieves metadata from Have I Been Pwned; it cannot identify whether an email was affected. The application does not ship the preview's historical catalogue snapshot.

To enable live self-checks, copy .env.example to .env, set HIBP_API_KEY to your authorized subscription key and ENABLE_LIVE_LOOKUP=true, then run `node --env-file=.env server.mjs`. Never commit the key. Live lookups disclose the supplied email to HIBP; no results is not proof of safety.

## Deployment and privacy

Deploy this Node service behind HTTPS. For public production use, configure a shared rate limiter, anti-bot controls, and email ownership verification before enabling live lookups. The included in-memory limiter is only a single-process development safeguard and does not replace those controls. Configure proxies not to log request bodies. No bulk endpoint, database, raw leaked credentials or email history is included. Provider errors never become a clean result. The original ChatGPT preview is unchanged.

Breach data is provided by [Have I Been Pwned](https://haveibeenpwned.com/), subject to its [API terms](https://haveibeenpwned.com/API/v3) and attribution requirements. MABRIG BreachCheck is independent of HIBP.
