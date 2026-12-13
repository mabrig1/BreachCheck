# Official API websites and integration choices

| Service | Official documentation | Role | Key/cost |
| --- | --- | --- | --- |
| XposedOrNot | https://xposedornot.com/api_doc | Primary email search and exposure metadata (`details=true`) | No key; free tier: 2/sec, 25/hour, 100/day per IP for email checks |
| LeakCheck Public | https://docs.leakcheck.io/public-api/lookup | Opt-in fallback only when XON returns 429; public sources and aggregate categories | No key; 1 request/sec; attribution required |
| HIBP Pwned Passwords | https://haveibeenpwned.com/API/v3#PwnedPasswords | Client-side SHA-1 range checks | Free; no key |
| HIBP public breach catalogue | https://haveibeenpwned.com/API/v3#AllBreaches | Browse incident metadata, not personal email matches | No key; CC BY 4.0 attribution |
| HIBP email API | https://haveibeenpwned.com/API/v3#BreachesForAccount | Optional paid provider | Valid subscription key: https://haveibeenpwned.com/API/Key |
| XposedOrNot paid plans | https://plus.xposedornot.com/ | Future higher-volume operation | Paid/key; not purchased or integrated |

Verified against official docs and provider test/example responses during this repair. Quotas and plans can change; consult the linked docs.

## Endpoints

- XON: `https://api.xposedornot.com/v1/check-email/{encoded_email}?details=true`
- LeakCheck Public: `https://leakcheck.io/api/public?check={first_24_hex_of_sha256_email}`
- Pwned Passwords: `https://api.pwnedpasswords.com/range/{first_5_sha1_characters}`
- HIBP catalogue: `https://haveibeenpwned.com/api/v3/breaches`
- HIBP email: `https://haveibeenpwned.com/api/v3/breachedaccount/{encoded_email}?truncateResponse=false`

## Open-source repositories cloned and reviewed

- https://github.com/XposedOrNot/XposedOrNot-API — MIT; inspected commit `199603e95ff5359b7dc092fec357b19e3bd63164`. The live API uses `details=true`; generic error 404s must not be treated as safe results.
- https://github.com/XposedOrNot/XposedOrNot-JS — MIT; inspected commit `d4cf1af21a53c32c03d767a59d382b01b4a21908`. Used as a contract/reference. This app implements a small dependency-free browser/Worker adapter rather than bundling the Node SDK. The SDK version inspected uses `include_details`; the current API expects `details`.
- https://github.com/LeakCheck/leakcheck-api — official Python wrapper, reviewed for the Public API contract. No paid API or credential-returning endpoint is used.

Cloning any of these repositories provides software, not its hosted breach database. Self-hosting XON needs a datastore and legitimately sourced data; cloning alone cannot reproduce provider coverage. The live hosted APIs make this app functional.

## Architecture notes

A proxy provides consistent POST routes and permits LeakCheck requests without browser CORS limitations. It can also share a rate-limit allowance across visitors. The optional cache reduces repeated requests within an instance, but distributed rate control is a separate scaling task. There are no retries against a throttled provider and no IP rotation.

Provider responses never expose raw leaked passwords or personal field values. Missing dates/counts are shown as unknown. LeakCheck's `found` counts matched records and need not equal the number of source entries. Its `fields` applies across matches and is labelled accordingly.
