# DomainDrift

[![RepoShine 100/100](https://img.shields.io/badge/RepoShine-100%2F100-0b6e7a)](https://kindware.dev/reposhine/?repo=Brutus1066/domaindrift) [![crates.io](https://img.shields.io/crates/v/domaindrift)](https://crates.io/crates/domaindrift)

Did something change on your domains? DomainDrift checks the names you own, compares them with the state you last accepted, and shows **what changed**: DNS records, mail protection (SPF, DMARC, MTA-STS, DKIM), the **TLS certificate**, the **registration** and where `http://` and `https://` lead. It also points out problems such as a record left pointing at something anyone can claim, or a domain or certificate about to expire. It changes nothing on your domains.

![DomainDrift showing made-up names: mail records changed, DMARC weakened, a certificate renewed, a registration about to end, and a CNAME pointing at a name that does not exist](https://raw.githubusercontent.com/Brutus1066/domaindrift/main/docs/screenshot.png)

Output of `domaindrift demo`, rendered as an image. The demo's names and values are made up.

## Install

Windows, in PowerShell (no administrator rights needed):

```
irm https://raw.githubusercontent.com/Brutus1066/domaindrift/main/install.ps1 | iex
```

Linux and macOS:

```
curl -fsSL https://raw.githubusercontent.com/Brutus1066/domaindrift/main/install.sh | sh
```

Or `cargo install domaindrift --locked`, or download a binary from the releases page: Windows x64, Linux x64 and arm64 (static), macOS Apple silicon and Intel. Each release has a `SHA256SUMS.txt` and build attestations (`gh attestation verify FILE -R Brutus1066/domaindrift`).

## Usage

```
domaindrift                                   # the menu (in a terminal)
domaindrift example.com www.example.com       # first time: saves the baseline
domaindrift                                   # later (not in a terminal): checks every name in the baseline
domaindrift check                             # the same, explicitly
domaindrift accept                            # accept what the names look like now
domaindrift show example.com                  # everything seen, without the baseline
domaindrift forget old.example.com            # stop watching a name
domaindrift check --config domains.toml       # names and DKIM selectors from a file
domaindrift check --report drift.md --json    # a report file, or JSON for scripts
domaindrift demo                              # made-up names, offline
```

`domains.toml`:

```toml
names = ["example.com", "www.example.com"]
dkim = ["google", "selector1"]
ignore = ["web.Server", "www.example.com dns.A"]
```

A name may also be given as a web address (`https://example.com/shop`) or with its own letters (`bücher.example`).

`ignore` (or `--ignore`, repeatable) leaves out what you do not want to hear about: a fact (`web.Server`), a finding by its id (`web.no-csp`; ids are in the JSON report), or a whole area (`dns.*`), everywhere or for one name. Each report says how many things were left out.

### On a schedule

Exit codes (the same in every Kindware tool): `0` nothing to report, `1` findings at `--fail-on` (default `high`) or worse, `2` something could not be checked or the run failed, `3` something changed since the baseline but nothing is wrong. A cron job or scheduled task can run `domaindrift check` and alert on anything but 0:

```
0 7 * * *  domaindrift check --report /var/log/domaindrift.md || mail -s "Domains changed" you@example.com < /var/log/domaindrift.md
```

The baseline is one file in `%LOCALAPPDATA%\domaindrift` or `~/.local/state/domaindrift` (`DOMAINDRIFT_DATA` or `--baseline` change that).

## What it looks at

| Area | Watched for change | Judged now |
|------|--------------------|------------|
| DNS | A, AAAA, CNAME, MX, NS, TXT, CAA, DS, SOA (primary and contact; not the serial) | a CNAME, mail server or name server that does not exist, and whether anyone can register its domain; no CAA (information) |
| Mail | SPF, DMARC (for a subdomain also the record above it), MTA-STS with its policy, TLS-RPT, DKIM selectors you list | several SPF or DMARC records, `+all`, more than 10 SPF lookups through every `include`, an `include` of a domain anyone can register, no or report-only DMARC, an MTA-STS policy that cannot be read or leaves out a mail server |
| Certificate | issuer, names, key, validity, trust | not trusted by Mozilla's roots (wrong name, expired, missing intermediate), overdue for renewal |
| Registration | registrar, end date, status | ends within 30 days, being deleted, switched off by the registrar, no transfer lock (information) |
| Web | the redirect chain from `http://` and `https://`, HSTS | `http://` that does not end on `https://`, no HSTS |
| Headers and cookies | Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Server, X-Powered-By, and the name and flags of each cookie the page sets | no or weak Content-Security-Policy, a page that can be framed, no `nosniff`, no Referrer-Policy (information), a server that announces its version (information), cookies without `Secure` or `HttpOnly` |

The headers are read from the page the `https://` chain ends on, with one `GET /` that is already made for the redirect check. A page that could not be reached (a timeout, a server error) is shown as could not check, never as "header removed". A name that leads to another site, or whose front page answers 401, 403 or 404, has no page to judge; only where it leads is watched. Cookie values are dropped while the answer is read: only names and flags are kept, in the baseline and in reports. A header that was there and is gone, or a cookie that lost `Secure`, shows up as a change against your baseline.

## How it decides

- Unknown stays unknown: a timeout or a server error is shown as `? UNREAD`, never as "no change" or "gone", and accepting keeps the old value.
- A certificate renewed by the same authority for the same names is one quiet line. So is a domain that was paid for longer. A new authority, new names or a new registrar are changes.
- A certificate is late when less than 30% of its life is left (30 days at most), and that is serious below 15% (14 days at most). Programs renew with a third left, so one of 90 days, 45 days or 6 days is not reported before its renewal has failed.
- Addresses accepted before are not new, and neither are new ones behind an unchanged CNAME, so round-robin DNS and CDNs do not raise alarms.
- What the baseline did not know, because it could not be read then or because an older version did not look at it, is shown once as `noted` and added to the baseline.
- A subdomain without a DMARC record of its own is judged by the one above it, found the way RFC 9989 describes.
- Order and TTLs are ignored, and so is what differs on every visit: the part of an address after `?` (a sign-in page puts a fresh token there, which is never stored) and the nonce in a Content-Security-Policy.

## Safety

DomainDrift reads public DNS, asks the registry about each domain, makes a TLS handshake and a few `GET /` requests per name (and one for the MTA-STS policy, when there is one), and stores nothing but its baseline and a copy of the public list of registries. It connects only to public addresses (loopback, private, link-local and cloud-metadata addresses are refused unless you pass `--allow-private` for your own internal names), follows redirects only inside the names you check, and limits time and size. Check only names you own or may check.

## What it does not do

- It does not scan ports, guess subdomains or look for vulnerabilities in your sites.
- Some registries, such as those of `.de`, `.eu` and `.io`, publish no registration data over RDAP. For those only the ending is noted: keep an eye on the end date at your registrar.
- DNSSEC is not validated (the DS record is watched).
- Certificate transparency logs are not searched: see [subwatch](https://github.com/Brutus1066/subwatch).

## Data and privacy

No telemetry. It talks to your DNS resolver (or `--resolver`), to the names you give it, and to the registries: it asks the registry of each domain for its public registration data, and also about a domain your records point to that no longer exists. The list of registries comes from IANA (`data.iana.org`) once a week. `--no-registry` turns all of that off.

## Build from source

```
cargo build --release
cargo test
```

Rust 1.89 or newer. The tests use made-up DNS and web answers and do not go online; `cargo test --test live -- --ignored` asks a few real registries.

## Licence

MIT or Apache-2.0, at your choice.
