# Authentication security note

## Service and scope

The demo runs on 127.0.0.1. A process-local store holds profiles, encoded password hashes and sessions. Login counters also live in memory. The browser receives an opaque session cookie and a limited profile.

## Risks and changes

| Checks | Starter risk | Implementation |
|---|---|---|
| S01–04 | Fast unsalted hashes exposed password reuse. Weak validation allowed invalid records. | In src/passwords.js, acceptable checks 12–128 characters and a case-insensitive blocklist. hash uses Argon2id with a fresh library-generated salt. In src/app.js, address normalises and checks a restricted email format. |
| S05–06 | Different login errors disclosed registered addresses. | Login requires strings. matches runs verification even for an unknown user. Both failures return the same 401 body. This reduces timing differences without guaranteeing identical response times. |
| S07–09 | Unlimited guesses put accounts at risk. | In src/limits.js, createLimits tracks recent failures by account and IP. Login checks the limit before and after async verification. |
| S10–15 | Reused, predictable sessions continued to work after logout. | Login replaces the presented ID with 32 random bytes. The cookie uses Secure, HttpOnly, SameSite Strict and root path. POST logout deletes the session. The expired check enforces 30 minutes idle and eight hours total. |
| S16–20 | Full records, large bodies and stack traces exposed internal data or wasted resources. | profile returns only ID, email, name and creation time. API responses use no-store. Login and registration require JSON up to 10 KiB. Errors omit internals. |
| S21–22 | Request logs exposed passwords and omitted outcomes. | audit records login_success, login_failure or login_blocked with time, email and IP. Restrict log access because email and IP are personal data. |

## Verification

[Before](test-output-before.txt) had 5 passes, 22 failures and 5 pending tests. [After](test-output.txt) has 37 passes with no failures or pending tests. Local Node.js run only. The ten new checks cover email case, shared IPs, lock expiry, altered cookies, session renewal, duplicate registration, registration limits, secret leakage and separate account and IP thresholds. See [extension tests](test/my-tests.test.js).

## Decisions and trade-offs

Argon2id costs 19 MiB per hash, two iterations and one lane, following the [OWASP minimum](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html). Its memory cost makes offline guessing more expensive. Benchmark peak memory and latency before increasing these values.

### Lockout abuse on a campus network

S07 requires a 15-minute account lock after five failures in a rolling 15-minute window, even if the next password is correct. A student switching networks still has to wait. S08 applies the same rule to unknown addresses. S09 blocks a source IP after 20 failures across accounts. A shared campus address can therefore affect innocent users. Blocked requests return HTTP 429 with Retry-After and never restart the clock. A successful login clears only the account counter.

**Proposed alternative for a live portal.** A counter keyed only by email and IP together would give a fresh allowance on every network. Instead, consider a temporary block for each email–IP combination, a separate source limit and a higher account-wide threshold for additional verification. After three failures, consider a server-verified challenge with an accessible alternative. A signed, expiring HttpOnly device cookie could help distinguish students on shared Wi-Fi. It should never grant access or remove aggregate limits. Allow recovery only after verifying a single-use, short-lived link. Keep messages uniform and limit notification frequency. These proposals are outside the lab implementation.

### Registration privacy

An explicit duplicate warning identifies account holders and makes targeted phishing easier. Both valid requests run Argon2id, return the same HTTP 201 and message, and issue no session cookie. A duplicate leaves the account unchanged. Similar processing reduces timing differences without promising identical latency. A separate limit allows 20 valid requests per IP in 15 minutes before a 15-minute block. This lab choice limits hashing costs but may delay students sharing a campus IP.

The local demo says “Registration request processed. Please sign in.” It sends no mail. Returning users get less guidance. With a background mail queue, both cases could show “Check your email to continue registration.” Send new users a verification link and existing owners private sign-in or recovery guidance. Keep password reset responses uniform too.

## Before deployment

Add HTTPS with HSTS, MFA, verified recovery, a broader breached-password list, a shared atomic store, limits on concurrent hashing, and alerts on blocked logins. Validate browser behaviour under HTTPS.

## Privacy

Tests use fictional example.com identities and synthetic passwords. The package excludes real credentials, environment files and installed dependencies.
