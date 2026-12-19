# Changelog

## Unreleased (header and cookie checks, on the `headers-check` branch)

- Reads the response headers that say how a browser treats the page: Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, plus Server and X-Powered-By, and the name and flags (Secure, HttpOnly, SameSite) of each cookie. Cookie values are never kept.
- They are facts like the rest: one that goes away or weakens is a change against the baseline.
- New findings: `web.no-csp`, `web.csp-weak`, `web.no-frame-protection`, `web.no-nosniff`, `web.no-referrer-policy`, `web.version-disclosed`, `web.cookie-no-secure`, `web.cookie-no-httponly`.
- No new requests: the headers come from the `GET /` already made for the redirect check. A page that was not reached is "could not check".
- An existing baseline has none of these facts yet, so the first check after upgrading shows the headers that are now sent as new. Run `domaindrift accept` once to take them in.
- `show` and the first-check listing use a wider label column.
- The demo gained a Content-Security-Policy that went away (9 changes now, not 8).

## 0.1.0 (2026-12-13)

First release.

- Watches your own names: DNS records (A, AAAA, CNAME, MX, NS, TXT, CAA, DS, SOA), SPF, DMARC, MTA-STS, TLS-RPT, DKIM selectors you name, the TLS certificate, and where `http://` and `https://` lead, with HSTS.
- Compares with a baseline you accept. "Could not check" is never "no change" and never "removed"; renewals by the same authority are quiet; addresses seen before are not new.
- Finds problems now: a CNAME to a name that does not exist, a missing mail server, several or broken SPF records, more than 10 SPF lookups, `+all`, missing or report-only DMARC, untrusted, expiring or expired certificates, no HTTPS redirect, no HSTS.
- `check`, `accept`, `show`, `forget`, `demo`, an interactive menu, `--config`, `--resolver`, `--json`, `--report` (.md or .json), `--fail-on`.
- Read-only. Connects only to public addresses (unless `--allow-private`) and follows redirects only inside the names you check.
