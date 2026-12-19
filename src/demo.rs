//! `domaindrift demo`: made-up names under example.com, a baseline from a week ago and a check
//! now. Built in memory; nothing is sent anywhere.

use crate::model::{Fact, Host, Snapshot};
use crate::run::{self, Report};

pub const NOW: &str = "2026-12-13T09:00:00Z";
const BEFORE: &str = "2026-12-06T09:00:00Z";

fn host(name: &str, facts: &[(&str, &[&str])]) -> Host {
    let mut h = Host::new(name);
    h.set("dns.name", Fact::one("exists"));
    for (k, v) in facts {
        h.set(k, Fact::values(v.iter().map(|s| s.to_string()).collect()));
    }
    h
}

const ISSUER: &str = "C=US, O=Let's Encrypt, CN=R11";

fn apex(
    mx2: &str,
    dmarc: &str,
    fp: &str,
    until: &str,
    spf: &str,
    lookups: &str,
    csp: &[&str],
) -> Host {
    let mut h = host(
        "example.com",
        &[
            ("dns.A", &["93.184.215.14"]),
            ("dns.AAAA", &["2606:2800:21f:cb07:6820:80da:af6b:8b2c"]),
            ("dns.CAA", &["0 issue \"letsencrypt.org\""]),
            (
                "dns.DS",
                &["370 13 2 BE74359954660069D5C63D200C39F5603827D7DD02B56F120EE9F3A86764247C"],
            ),
            ("dns.MX", &["10 mx1.example.com", mx2]),
            ("dns.NS", &["a.iana-servers.net", "b.iana-servers.net"]),
            (
                "dns.SOA",
                &["primary ns.icann.org, contact noc.dns.icann.org"],
            ),
            (
                "dns.TXT",
                &["google-site-verification=6P08Ow5E-8Q0m6vQ7FMAqAYIDprkVV8fUf_7hZ4Qvc8"],
            ),
            ("mail.SPF", &[spf]),
            ("mail.SPF lookups", &[lookups]),
            ("mail.SPF problems", &[]),
            ("mail.DMARC", &[dmarc]),
            ("mail.MTA-STS", &[]),
            ("mail.TLS-RPT", &[]),
            ("tls.certificate", &[fp]),
            ("tls.issuer", &[ISSUER]),
            ("tls.subject", &["CN=example.com"]),
            ("tls.names", &["example.com", "www.example.com"]),
            (
                "tls.key",
                &["EC 256 sha256:3f1b0c9d8e7a6b5c4d3e2f1a0b9c8d7e"],
            ),
            ("tls.valid until", &[until]),
            ("tls.trust", &["trusted"]),
            ("tls.protocol", &["TLS 1.3"]),
            (
                "web.http",
                &["http://example.com/ 301 -> https://example.com/ 200"],
            ),
            ("web.https", &["https://example.com/ 200"]),
            ("web.HSTS", &["max-age=31536000; includeSubDomains"]),
            ("web.CSP", csp),
            ("web.X-Frame-Options", &["DENY"]),
            ("web.X-Content-Type-Options", &["nosniff"]),
            ("web.Referrer-Policy", &["strict-origin-when-cross-origin"]),
        ],
    );
    let second = mx2.split_whitespace().nth(1).unwrap_or_default();
    h.set(
        "dns.MX hosts",
        Fact::values(vec![
            "mx1.example.com: exists".into(),
            format!("{second}: exists"),
        ]),
    );
    h
}

fn shop(target: &str) -> Host {
    host(
        "shop.example.com",
        &[
            ("dns.A", &[]),
            ("dns.CNAME", &["example-shop.storefront-host.example"]),
            ("dns.CNAME target", &[target]),
            ("tls.certificate", &["no address"]),
            ("web.http", &["no address"]),
            ("web.https", &["no address"]),
        ],
    )
}

pub fn snapshots() -> (Snapshot, Snapshot) {
    let base = Snapshot::new(
        BEFORE.into(),
        vec![
            crate::diff::accept(
                None,
                &apex(
                    "20 mx2.example.com",
                    "v=DMARC1; p=reject; rua=mailto:dmarc@example.com",
                    "9a1f0e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeef",
                    "2026-12-28T08:14:02Z",
                    "v=spf1 mx include:_spf.mailhost.example -all",
                    "4",
                    &["default-src 'self'; frame-ancestors 'none'"],
                ),
            ),
            crate::diff::accept(None, &shop("example-shop.storefront-host.example: exists")),
        ],
    );
    let now = Snapshot::new(
        NOW.into(),
        vec![
            apex(
                "20 mx.mail-relay.example.net",
                "v=DMARC1; p=none",
                "c42e6a1b7f3d09e8a5b2c4d6e8f0a1b3c5d7e9f1a2b4c6d8e0f1a3b5c7d9e2f4",
                "2027-03-07T08:14:02Z",
                "v=spf1 mx include:_spf.mailhost.example include:bulk.example include:relay.example -all",
                "12",
                &[],
            ),
            shop("example-shop.storefront-host.example: does not exist"),
        ],
    );
    (base, now)
}

pub fn report() -> Report {
    let (base, now) = snapshots();
    let at = NOW.parse::<jiff::Timestamp>().unwrap().as_second();
    run::build(Some(&base), &now, at)
}

#[cfg(test)]
mod tests {
    use crate::checks::Severity;
    use crate::diff::Change;

    #[test]
    fn the_demo_shows_each_kind_of_change() {
        let r = super::report();
        assert_eq!(r.changes(), 9, "{:#?}", r.hosts[0].changes);
        let apex = &r.hosts[0];
        assert!(
            apex.changes
                .iter()
                .any(|c| matches!(c, Change::Renewed { .. }))
        );
        assert!(
            apex.changes
                .iter()
                .any(|c| matches!(c, Change::Added { key, .. } if key == "dns.MX"))
        );
        let ids: Vec<&str> = r.findings().map(|f| f.id).collect();
        assert!(
            apex.changes
                .iter()
                .any(|c| matches!(c, Change::Changed { key, new, .. } if key == "web.CSP" && new.is_empty())),
            "a Content-Security-Policy that went away is a change"
        );
        for want in [
            "dns.dangling-cname",
            "mail.spf-lookups",
            "mail.dmarc-none",
            "web.no-csp",
        ] {
            assert!(ids.contains(&want), "{want} missing from {ids:?}");
        }
        assert_eq!(r.count(Severity::High), 2);
        assert_eq!(r.exit_code(Some(Severity::High)), 2);
    }
}
