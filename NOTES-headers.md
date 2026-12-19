# Header and cookie checks: notes for whoever works on this next

Branch `headers-check`. Gitea only (K3rm1t/domaindrift). Not on GitHub, not released, not on
crates.io. A solo job of the terminal Claude with the owner; no one else has touched it.
When this becomes a collaboration, start here.

## What it does

Adds one more thing to read from the answer domaindrift already gets: the browser-facing
response headers and the flags of the cookies. They become ordinary facts (`web.CSP`,
`web.X-Frame-Options`, `web.X-Content-Type-Options`, `web.Referrer-Policy`,
`web.Permissions-Policy`, `web.Server`, `web.X-Powered-By`, `web.cookies`), so the existing
baseline and diff code handles "a header went away" with no new diff logic.

## Rules this keeps (do not break them)

- **No new requests.** The headers come from the `GET /` that the redirect check already makes.
- **Read-only, same limits.** Public addresses only, in-scope redirects only, same timeouts.
- **Cookie values never leave `live::parse_cookie`.** Only name and flags are kept. A test
  (`security_headers_and_cookies`) asserts the value is absent from the parsed struct.
- **Unknown stays unknown.** If the page the https chain ends on was not reached (error page,
  redirect to another site, loop, plain http), every header fact is `Unchecked`, never "none".
  "No HTTPS server" is "none" (like HSTS), so sites without HTTPS do not raise a standing
  "could not check".
- **Header values are untrusted.** Control characters are removed and values are cut at 1024
  characters before they are stored or shown.
- Same rule as the sister tools: no advice about getting around a block, no probing for
  weaknesses. This only reports what the owner's own server already says.

## Where things are

| File | What |
|------|------|
| `src/net.rs` | `Security`, `Cookie`, `Response.security` |
| `src/live.rs` | `parse_head` reads the headers; `parse_cookie` drops the value; `clean` |
| `src/headers.rs` | facts for each kind of answer (`Page`), CSP reading, framing, version check |
| `src/collect.rs` | `follow()` returns `Followed { chain, hsts, page }`: headers of the *last* https page |
| `src/checks.rs` | `header_findings()`: the eight new findings |
| `src/demo.rs` | demo shows a CSP that went away |

## Decisions worth knowing

- **Last page, not first.** HSTS keeps coming from the first https response (existing
  behaviour). The other headers come from the page the chain ends on, because a redirect
  answer has different headers from the page.
- **Several CSP headers** are joined with ", " and judged one by one; only a weakness that
  every policy has counts (browsers enforce all of them).
- **CSP is judged only on script control** (`script-src`, else `default-src`): no limit,
  `'unsafe-inline'` without a nonce/hash/`strict-dynamic`, `'unsafe-eval'`, or `*` `http:`
  `https:` `data:`. It does not try to be a full CSP evaluator on purpose.
- **Severities:** missing Secure on a cookie is Medium; the rest are Low or Info. Many cookies
  (analytics, consent) are meant to be script-readable, so HttpOnly says "if it holds a session".
- **Upgrade noise:** an old baseline has no header facts, so the first check shows them as new.
  `domaindrift accept` once. Documented in the CHANGELOG.
- Left out on purpose: SameSite findings (browsers default to Lax), Permissions-Policy findings
  (too much noise), COOP/COEP/CORP, reading headers from other paths than `/`.

## Stage 2 of the suite plan (branch `core-0.2`, 2026-12-19)

Moved onto `kindware-core` (private Gitea repo, git dependency on a fixed rev): the Severity type and the exit-code contract (0 clean, 1 findings at --fail-on, 2 could not check/run, 3 changed but fine). This is a breaking change of the exit codes; see CHANGELOG. NOT done on purpose: the shared flags (`--jsonl --baseline ...`): domaindrift's `--baseline` means its snapshot file, a different thing from the core's finding-id list, and `--json` writes one document. Next: fold webdossier's header logic into the same collector (see SUITE-PLAN-kindware-tools.md).

## Checks run

`cargo test` (57 tests, all passing), `cargo clippy --all-targets -- -D warnings`, and a live
`check` of the owner's own names with a throw-away data folder. `cargo fmt` is a convention
in this repo (unlike fuzztally).

## Ideas not started

- A `--headers-only` quiet mode for a cron job? (the normal `check --fail-on` already works.)
- Reading `/.well-known/security.txt` (one more GET; would need the owner's OK, since it is a
  new request).
