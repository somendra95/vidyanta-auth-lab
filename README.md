# Vidyanta | Secure Authentication Lab

Local Node.js service for a fictional college. The four routes support registration, login, account lookup and logout. Use synthetic accounts only.

## Reproduce the checks

Use Node.js 24 and npm. Run `npm ci`, then `npm test`. The recorded result is **37 passed, 0 failed**. The two required suites match the EdVyro originals byte for byte.

Run `npm start` and open http://localhost:4870 for the demo. The server binds to IPv4 loopback. Browsers may restrict Secure cookies over local HTTP. The tests send cookies explicitly and check their attributes. All data disappears on restart.

[Security decisions](SECURITY-NOTE.md) · [Before](test-output-before.txt) · [After](test-output.txt) · [Original brief](LAB-BRIEF.md)

## Contributions

EdVyro provided the starter and required tests. Somendra chose Argon2id, supplied a verification example and explained registration privacy, lockout trade-offs, session protection and logging. AI assistance covered implementation, additional tests, test execution and documentation.
