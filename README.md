# DomainDrift

[![RepoShine 100/100](https://img.shields.io/badge/RepoShine-100%2F100-0b6e7a)](https://kindware.dev/reposhine/?repo=Brutus1066/domaindrift) [![crates.io](https://img.shields.io/crates/v/domaindrift)](https://crates.io/crates/domaindrift)

Did something change on your domains? DomainDrift checks the names you own, compares them with the state you last accepted, and shows **what changed**: DNS records, mail protection (SPF, DMARC, MTA-STS, DKIM), the **TLS certificate** and where `http://` and `https://` lead. It also points out problems such as a record left pointing at something anyone can claim, or a certificate about to expire. It changes nothing on your domains.

![DomainDrift showing made-up names: mail records changed, DMARC weakened, a certificate renewed, and a CNAME pointing at a name that does not exist](https://raw.githubusercontent.com/Brutus1066/domaindrift/main/docs/screenshot.png)

Output of `domaindrift demo`, rendered as an image. The demo's names and values are made up.

## Install

Windows, in PowerShell (no administrator rights needed):

```
irm https://raw.githubusercontent.com/Brutus1066/domaindrift/main/install.ps1 | iex
```

Linux:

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
```

### On a schedule

Exit codes (the same in every Kindware tool): `0` nothing to report, `1` findings at `--fail-on` (default `high`) or worse, `2` something could not be checked or the run failed, `3` something changed since the baseline but nothing is wrong. A cron job or scheduled task can run `domaindrift check` and alert on anything but 0:

```
0 7 * * *  domaindrift check --report /var/log/domaindrift.md || mail -s "Domains changed" you@example.com < /var/log/domaindrift.md
```

The baseline is one file in `%LOCALAPPDATA%\domaindrift` or `~/.local/state/domaindrift` (`DOMAINDRIFT_DATA` or `--baseline` change that).

## What it looks at

| Area | Watched for change | Judged now |
|------|--------------------|------------|
| DNS | A, AAAA, CNAME, MX, NS, TXT, CAA, DS, SOA (primary and contact; not the serial) | a CNAME to a name that does not exist, an MX host that does not exist, no CAA (information) |
| Mail | SPF, DMARC, MTA-STS, TLS-RPT, DKIM selectors you list | several SPF or DMARC records, `+all`, more than 10 SPF lookups through every `include`, no or report-only DMARC |
| Certificate | issuer, names, key, validity, trust | not trusted by Mozilla's roots (wrong name, expired, missing intermediate), expiring in 30 or 14 days |
| Web | the redirect chain from `http://` and `https://`, HSTS | `http://` that does not end on `https://`, no HSTS |
| Headers and cookies | Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Server, X-Powered-By, and the name and flags of each cookie the page sets | no or weak Content-Security-Policy, a page that can be framed, no `nosniff`, no Referrer-Policy (information), a server that announces its version (information), cookies without `Secure` or `HttpOnly` |

The headers are read from the page the `https://` chain ends on, with one `GET /` that is already made for the redirect check. A page that could not be reached (a timeout, a server error) is shown as could not check, never as "header removed". A name that leads to another site, or whose front page answers 401, 403 or 404, has no page to judge; only where it leads is watched. Cookie values are dropped while the answer is read: only names and flags are kept, in the baseline and in reports. A header that was there and is gone, or a cookie that lost `Secure`, shows up as a change against your baseline.

## How it decides

- Unknown stays unknown: a timeout or a server error is shown as `? UNREAD`, never as "no change" or "gone", and accepting keeps the old value.
- A certificate renewed by the same authority for the same names is one quiet line. A new authority or new names are changes.
- Addresses accepted before are not new, so round-robin DNS and CDNs do not raise alarms.
- Order and TTLs are ignored, and so is what differs on every visit: the part of an address after `?` (a sign-in page puts a fresh token there, which is never stored) and the nonce in a Content-Security-Policy.

## Safety

DomainDrift reads public DNS, makes a TLS handshake and a few `GET /` requests per name, and stores nothing but its baseline. It connects only to public addresses (loopback, private, link-local and cloud-metadata addresses are refused unless you pass `--allow-private` for your own internal names), follows redirects only inside the names you check, and limits time and size. Check only names you own or may check.

## What it does not do

- It does not scan ports, guess subdomains or look for vulnerabilities in your sites.
- DNSSEC is not validated (the DS record is watched).
- Certificate transparency logs are not searched: see [subwatch](https://github.com/Brutus1066/subwatch).

## Data and privacy

No telemetry. It talks to your DNS resolver (or `--resolver`) and to the names you give it, and to nothing else.

## Build from source

```
cargo build --release
cargo test
```

Rust 1.89 or newer. The tests use made-up DNS and web answers and never go online.

## Licence

MIT or Apache-2.0, at your choice.
