# Changelog

## 1.0.0

New:

- **The registration of each domain**, from its registry (RDAP): registrar, end date and status. Findings: `reg.expiring`, `reg.deleting`, `reg.hold`, `reg.no-lock`. A new registrar is a change; a domain paid for longer is one quiet line. `--no-registry` turns it off.
- **Names anyone can register.** When a mail server, a name server or an SPF `include` is in a domain that does not exist, the registry is asked whether it is free. New finding `dns.ns-missing`.
- **The MTA-STS policy file** is read and compared with the mail servers: `mail.mta-sts-broken`, `mail.mta-sts-mismatch`.
- `--ignore` and `ignore` in the configuration file, for all names or one.
- Names are accepted as web addresses and with letters such as `ü`.
- The installer works on macOS.

Fixed:

- **A TXT record with a letter such as `ü` near its start could crash the whole run.**
- **False alarms for short certificates.** One of 45 or 6 days was reported although its renewal was not due. The limits now follow the certificate's life.
- **A subdomain without a DMARC record was reported although the record above it covers it.** DMARC follows RFC 9989 now: `sp`, `t=y` and `psd` count, `pct` does not.
- What could not be read when the baseline was accepted, and what an older version did not look at, is no longer a change. It is shown once as `noted` and added.
- New addresses behind an unchanged CNAME are not a change.
- An answer that was cut off, or that came after an "Early Hints" answer, was read as an answer without headers.
- `Strict-Transport-Security: max-age=0` counts as switched off.
- An SPF `include` reached in two ways was counted once and reported as a loop. Receivers count it twice, and so does DomainDrift now.
- A long Content-Security-Policy was judged by its first 1024 characters.
- `show` now writes `--report`.
- A reader that closes the output early, such as `head`, no longer causes a crash.
- One server that does not answer is one line, not one for each fact it hides.

## 0.2.0

- **Breaking: new exit codes, the same in every Kindware tool.** `0` nothing to report. `1` findings at `--fail-on` (default `high`) or worse (was `2`). `2` something could not be checked, or the run failed (was `3` for "could not check" and `1` for errors). `3` something changed since the baseline but nothing is wrong (was `2`). A script that alerts on "anything but 0" keeps working; one that tests for a specific code must change.
- **Reads the headers and cookies of the page:** Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Server, X-Powered-By, and the name and flags of each cookie, never its value. One that goes away or weakens is a change. New findings: `web.no-csp`, `web.csp-weak`, `web.no-frame-protection`, `web.no-nosniff`, `web.no-referrer-policy`, `web.version-disclosed`, `web.cookie-no-secure`, `web.cookie-no-httponly`. No new requests: they come from the `GET /` already made.
- **Fixed: a name behind a sign-in page changed on every check.** Such a page (Cloudflare Access, OAuth) puts a fresh token in the address, and 0.1.0 kept the whole address in the baseline and in reports. What follows `?` is no longer kept; the first check with 0.2.0 removes it from an existing baseline. Such a token is short-lived, but you may want to delete old report files.
- Fixed: a timeout or DNS failure halfway through a redirect was shown as a change. It is "could not check" now.
- A name that leads to another site, or whose front page answers 401, 403 or 404 (as many API hosts do), has no page to judge. That is a lasting state and not "could not check", so a scheduled run can end with `0`.
- The nonce in a Content-Security-Policy, new in every answer, is not a change.
- A change far into a long value is shown from where it starts.
- `Report::core_findings()` gives every finding as a `kindware_core::Finding`, for tools that combine several Kindware tools. JSON reports keep their form.
- After upgrading, the first check shows the headers that are sent now as new. `domaindrift accept` takes them in.

## 0.1.0 (2026-12-13)

First release.

- Watches your own names: DNS records (A, AAAA, CNAME, MX, NS, TXT, CAA, DS, SOA), SPF, DMARC, MTA-STS, TLS-RPT, DKIM selectors you name, the TLS certificate, and where `http://` and `https://` lead, with HSTS.
- Compares with a baseline you accept. "Could not check" is never "no change" and never "removed"; renewals by the same authority are quiet; addresses seen before are not new.
- Finds problems now: a CNAME to a name that does not exist, a missing mail server, several or broken SPF records, more than 10 SPF lookups, `+all`, missing or report-only DMARC, untrusted, expiring or expired certificates, no HTTPS redirect, no HSTS.
- `check`, `accept`, `show`, `forget`, `demo`, an interactive menu, `--config`, `--resolver`, `--json`, `--report` (.md or .json), `--fail-on`.
- Read-only. Connects only to public addresses (unless `--allow-private`) and follows redirects only inside the names you check.
