1SF PUBLIC WEBSITE — SECURITY-HARDENED BUILD

DEPLOY
1) Extract this ZIP.
2) Upload the files inside to a PRIVATE GitHub repository (recommended).
3) In Render, create a Blueprint and connect the repository.
4) When asked for environment variables, set:
   LOGIN_PASS = a unique random password of at least 12 characters
   Do NOT use @1sf as the public password.
5) Deploy. Share only the generated HTTPS website address.

SECURITY INCLUDED
- No default password: service refuses to start until LOGIN_PASS is set.
- Login attempt rate limit (8 attempts / IP / 10 minutes).
- Authenticated session cookie: HttpOnly, SameSite=Strict, Secure on HTTPS.
- Random 256-bit session IDs and 12-hour expiry.
- Same-origin checks on login and download endpoint.
- Basic security response headers.
- Proxy blocks private/local IP destinations (SSRF protection).
- Per-IP request throttling and maximum 2 concurrent downloads.
- Maximum 100 MB per download; streaming avoids buffering the whole file in RAM.
- Request/connection timeouts.

IMPORTANT LIMITATIONS
No website can be guaranteed 100% unhackable. These controls reduce common risks,
but cannot stop every vulnerability, stolen passwords, malicious dependencies,
provider/account compromise, or large DDoS attacks.
For a public site, keep GitHub and Render accounts protected with 2FA, never publish
secrets in source code, keep dependencies/runtime updated, and use a provider-level
WAF/DDoS protection such as Cloudflare if the site becomes popular.
The free Render plan may sleep when idle and has usage limits.
