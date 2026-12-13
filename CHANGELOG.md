# Changelog

## 0.1.0 (2026-12-13)

First release.

- Watches your own names: DNS records (A, AAAA, CNAME, MX, NS, TXT, CAA, DS, SOA), SPF, DMARC, MTA-STS, TLS-RPT, DKIM selectors you name, the TLS certificate, and where `http://` and `https://` lead, with HSTS.
- Compares with a baseline you accept. "Could not check" is never "no change" and never "removed"; renewals by the same authority are quiet; addresses seen before are not new.
- Finds problems now: a CNAME to a name that does not exist, a missing mail server, several or broken SPF records, more than 10 SPF lookups, `+all`, missing or report-only DMARC, untrusted, expiring or expired certificates, no HTTPS redirect, no HSTS.
- `check`, `accept`, `show`, `forget`, `demo`, an interactive menu, `--config`, `--resolver`, `--json`, `--report` (.md or .json), `--fail-on`.
- Read-only. Connects only to public addresses (unless `--allow-private`) and follows redirects only inside the names you check.
