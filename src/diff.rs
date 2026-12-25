//! What changed since the accepted baseline.

use crate::headers;
use crate::model::{self, Fact, Host, KNOWN_ADDRESSES};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Change {
    Added {
        key: String,
        values: Vec<String>,
    },
    Removed {
        key: String,
        values: Vec<String>,
    },
    Changed {
        key: String,
        old: Vec<String>,
        new: Vec<String>,
    },
    /// The certificate was replaced by one from the same organization for the same names, or
    /// the domain was paid for longer.
    Renewed {
        key: String,
        old_until: String,
        new_until: String,
    },
    /// New addresses behind the same CNAME: whoever runs its target moves them around.
    Moved {
        key: String,
        values: Vec<String>,
    },
    /// Not known when the baseline was accepted: it failed then, or this version is the first
    /// to look at it. Goes into the baseline by itself.
    Learned {
        key: String,
        values: Vec<String>,
    },
    /// Could not be checked now: nothing is known about it, in either direction.
    Unchecked {
        key: String,
        why: String,
    },
}

impl Change {
    pub fn key(&self) -> &str {
        match self {
            Change::Added { key, .. }
            | Change::Removed { key, .. }
            | Change::Changed { key, .. }
            | Change::Unchecked { key, .. }
            | Change::Renewed { key, .. }
            | Change::Moved { key, .. }
            | Change::Learned { key, .. } => key,
        }
    }
    /// Counts as a change (exit code 3).
    pub fn counts(&self) -> bool {
        matches!(self, Change::Added { .. } | Change::Removed { .. } | Change::Changed { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostDiff {
    pub name: String,
    /// No baseline for this name yet: it was saved now.
    pub first: bool,
    pub changes: Vec<Change>,
}

/// Facts that change with every certificate renewal.
const RENEWAL: [&str; 5] = ["tls.certificate", "tls.valid from", "tls.valid until", "tls.key", "tls.subject"];

/// Facts that are missing from a baseline for a reason other than "none": older versions did not
/// look at them, or they are there only together with something else.
fn is_extra(key: &str) -> bool {
    matches!(key, "dns.NS hosts" | "mail.DMARC above" | "mail.MTA-STS policy") || headers::KEYS.contains(&key) || is_optional(key)
}

/// Only there when asked for.
fn is_optional(key: &str) -> bool {
    key.starts_with("mail.DKIM ") || model::area(key) == "reg"
}

fn is_address(key: &str) -> bool {
    key == "dns.A" || key == "dns.AAAA"
}

/// The organization (O=) of a distinguished name, else the whole name. Authorities rotate
/// their intermediate certificates (Let's Encrypt R10/R11), so only the organization counts.
pub fn organization(dn: &str) -> &str {
    dn.split(", ").find_map(|p| p.strip_prefix("O=")).unwrap_or(dn)
}

pub fn compare(old: &Host, new: &Host) -> Vec<Change> {
    let mut out = Vec::new();
    let unchecked_areas: BTreeSet<&str> =
        new.facts.iter().filter(|(_, f)| matches!(f, Fact::Unchecked(_))).map(|(k, _)| model::area(k)).collect();
    let name_unknown = matches!(new.facts.get("dns.name"), Some(Fact::Unchecked(_)));

    // Renewal: same organization, same names, only dates, key and serial changed.
    let same = |k: &str| old.get(k) == new.get(k);
    let issuer_org = |h: &Host| h.get("tls.issuer").and_then(|v| v.first()).map(|s| organization(s).to_string());
    let cert_changed = old.get("tls.certificate").is_some() && new.get("tls.certificate").is_some() && !same("tls.certificate");
    let renewed = cert_changed
        && issuer_org(old) == issuer_org(new)
        && same("tls.names")
        && old.get("tls.certificate").is_some_and(|v| v.len() == 1 && !v[0].starts_with("no "))
        && new.get("tls.certificate").is_some_and(|v| v.len() == 1 && !v[0].starts_with("no "));
    if renewed {
        let until = |h: &Host| h.get("tls.valid until").and_then(|v| v.first().cloned()).unwrap_or_default();
        out.push(Change::Renewed { key: "tls.certificate".into(), old_until: until(old), new_until: until(new) });
    }

    let keys: BTreeSet<&String> = old.facts.keys().chain(new.facts.keys()).collect();
    for key in keys {
        if renewed && (RENEWAL.contains(&key.as_str()) || key == "tls.issuer") {
            continue;
        }
        if key == "reg.expires"
            && let (Some([before]), Some([after])) = (old.get(key), new.get(key))
            && before < after
        {
            out.push(Change::Renewed { key: key.clone(), old_until: before.clone(), new_until: after.clone() });
            continue;
        }
        let o = old.facts.get(key);
        let n = new.facts.get(key);
        match (o, n) {
            (_, Some(Fact::Unchecked(why))) => out.push(Change::Unchecked { key: key.clone(), why: why.clone() }),
            (Some(Fact::Unchecked(_)), Some(Fact::Values(nv))) => {
                if !nv.is_empty() {
                    out.push(Change::Learned { key: key.clone(), values: nv.clone() });
                }
            }
            // The page moved to another site or is gone: the redirect says so, once.
            (Some(Fact::Values(_)), None) if headers::KEYS.contains(&key.as_str()) && new.get("web.https").is_some() => {}
            // Told at another name this time, or not asked for.
            (Some(_), None) if is_extra(key) => {}
            (Some(Fact::Values(ov)), None) => {
                // What was not reached is listed with its reason; the rest hangs on it.
                let is_unknown = name_unknown || unchecked_areas.contains(model::area(key));
                if !is_unknown && !ov.is_empty() {
                    out.push(Change::Removed { key: key.clone(), values: ov.clone() });
                }
            }
            (None, Some(Fact::Values(nv))) if is_extra(key) => {
                if !nv.is_empty() {
                    out.push(Change::Learned { key: key.clone(), values: nv.clone() });
                }
            }
            (None, Some(Fact::Values(nv))) => {
                if !nv.is_empty() {
                    out.push(Change::Added { key: key.clone(), values: nv.clone() });
                }
            }
            (Some(Fact::Values(ov)), Some(Fact::Values(nv))) if ov != nv => {
                if is_address(key) {
                    let known: BTreeSet<&String> = ov.iter().chain(&old.known_addresses).collect();
                    let added: Vec<String> = nv.iter().filter(|a| !known.contains(a)).cloned().collect();
                    let same_cname = same("dns.CNAME") && old.get("dns.CNAME").is_some_and(|c| !c.is_empty());
                    if !added.is_empty() && same_cname {
                        out.push(Change::Moved { key: key.clone(), values: added });
                    } else if !added.is_empty() {
                        out.push(Change::Added { key: key.clone(), values: added });
                    }
                    if nv.is_empty() {
                        out.push(Change::Removed { key: key.clone(), values: ov.clone() });
                    }
                } else if ov.len() <= 1 && nv.len() <= 1 {
                    out.push(Change::Changed { key: key.clone(), old: ov.clone(), new: nv.clone() });
                } else {
                    // Which servers there are is told by the records themselves.
                    let is_told = |v: &String| matches!(key.as_str(), "dns.MX hosts" | "dns.NS hosts") && v.ends_with(": exists");
                    let added: Vec<String> = nv.iter().filter(|v| !ov.contains(v) && !is_told(v)).cloned().collect();
                    let removed: Vec<String> = ov.iter().filter(|v| !nv.contains(v) && !is_told(v)).cloned().collect();
                    if !added.is_empty() {
                        out.push(Change::Added { key: key.clone(), values: added });
                    }
                    if !removed.is_empty() {
                        out.push(Change::Removed { key: key.clone(), values: removed });
                    }
                }
            }
            (Some(Fact::Values(_)), Some(Fact::Values(_))) => {}
            (Some(Fact::Unchecked(_)), None) | (None, None) => {}
        }
    }
    // An issuer change within the same organization is not news.
    out.retain(|c| match c {
        Change::Changed { key, old, new } if key == "tls.issuer" => {
            organization(old.first().map_or("", |s| s)) != organization(new.first().map_or("", |s| s))
        }
        _ => true,
    });
    out
}

/// Puts into the baseline what it did not know, and nothing else. Also that there was nothing:
/// what appears later is then new.
pub fn learn(base: &mut Host, new: &Host) {
    for (key, fact) in &new.facts {
        let is_unknown = match base.facts.get(key) {
            None => is_extra(key),
            Some(known) => matches!(known, Fact::Unchecked(_)),
        };
        if is_unknown && fact.ok().is_some() {
            base.facts.insert(key.clone(), fact.clone());
        }
    }
}

/// The new baseline for a name: what was seen now, except what could not be checked, which
/// keeps its old value. Addresses ever accepted are remembered.
pub fn accept(old: Option<&Host>, new: &Host) -> Host {
    let mut h = new.clone();
    h.known_addresses.clear();
    if let Some(old) = old {
        for (k, f) in &old.facts {
            let keep = match new.facts.get(k) {
                Some(Fact::Unchecked(_)) => true,
                None => {
                    is_optional(k)
                        || matches!(new.facts.get("dns.name"), Some(Fact::Unchecked(_)))
                        || new.facts.iter().any(|(nk, nf)| matches!(nf, Fact::Unchecked(_)) && model::area(nk) == model::area(k))
                }
                _ => false,
            };
            if keep {
                h.facts.insert(k.clone(), f.clone());
            }
        }
    }
    let mut known: Vec<String> = Vec::new();
    let mut push = |a: &String| {
        if !known.contains(a) {
            known.push(a.clone());
        }
    };
    for k in ["dns.A", "dns.AAAA"] {
        h.get(k).unwrap_or_default().iter().for_each(&mut push);
    }
    if let Some(old) = old {
        for k in ["dns.A", "dns.AAAA"] {
            old.get(k).unwrap_or_default().iter().for_each(&mut push);
        }
        old.known_addresses.iter().for_each(&mut push);
    }
    known.truncate(KNOWN_ADDRESSES);
    h.known_addresses = known;
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(facts: &[(&str, &[&str])]) -> Host {
        let mut h = Host::new("x.org");
        h.set("dns.name", Fact::one("exists"));
        for (k, v) in facts {
            h.set(k, Fact::values(v.iter().map(|s| s.to_string()).collect()));
        }
        h
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_header_that_goes_away_or_weakens_is_a_change() {
        let old = host(&[
            ("web.CSP", &["default-src 'self'"]),
            ("web.X-Frame-Options", &["DENY"]),
            ("web.X-Content-Type-Options", &["nosniff"]),
            ("web.cookies", &["sid: Secure; HttpOnly"]),
        ]);
        let new = host(&[
            ("web.CSP", &[]),
            ("web.X-Frame-Options", &["SAMEORIGIN"]),
            ("web.X-Content-Type-Options", &["nosniff"]),
            ("web.cookies", &["sid: HttpOnly"]),
        ]);
        let c = compare(&old, &new);
        assert_eq!(
            c,
            [
                // one value to none is a change, as with HSTS
                Change::Changed { key: "web.CSP".into(), old: s(&["default-src 'self'"]), new: s(&[]) },
                Change::Changed { key: "web.X-Frame-Options".into(), old: s(&["DENY"]), new: s(&["SAMEORIGIN"]) },
                Change::Changed { key: "web.cookies".into(), old: s(&["sid: Secure; HttpOnly"]), new: s(&["sid: HttpOnly"]) },
            ]
        );
        assert!(c.iter().all(Change::counts));
    }

    #[test]
    fn headers_not_read_this_time_are_neither_removed_nor_changed() {
        let old = host(&[("web.CSP", &["default-src 'self'"])]);
        let mut new = host(&[]);
        new.set("web.CSP", Fact::Unchecked("the page answered 503".into()));
        let c = compare(&old, &new);
        assert!(matches!(c.as_slice(), [Change::Unchecked { .. }]), "{c:?}");
        assert!(!c[0].counts());
        // and accepting keeps what was known
        assert_eq!(accept(Some(&old), &new).get("web.CSP").unwrap(), ["default-src 'self'"]);
    }

    #[test]
    fn a_baseline_from_before_headers_were_read_takes_them_in() {
        let old = host(&[("web.https", &["https://x.org/ 200"])]);
        let new = host(&[("web.https", &["https://x.org/ 200"]), ("web.CSP", &["default-src 'self'"]), ("web.X-Powered-By", &[])]);
        assert_eq!(compare(&old, &new), [Change::Learned { key: "web.CSP".into(), values: s(&["default-src 'self'"]) }]);
        let mut base = old;
        learn(&mut base, &new);
        let later = host(&[("web.https", &["https://x.org/ 200"]), ("web.X-Powered-By", &["PHP"])]);
        assert_eq!(compare(&base, &later).iter().filter(|c| c.counts()).count(), 1, "nothing was sent, and now something is");
    }

    #[test]
    fn identical_and_reordered_is_no_change() {
        let a = host(&[("dns.MX", &["10 a.x.org", "20 b.x.org"]), ("dns.A", &["1.1.1.1"])]);
        let b = host(&[("dns.MX", &["20 b.x.org", "10 a.x.org"]), ("dns.A", &["1.1.1.1"])]);
        assert_eq!(compare(&a, &b), []);
    }

    #[test]
    fn records_added_removed_changed() {
        let old = host(&[
            ("dns.MX", &["10 a.x.org", "20 b.x.org"]),
            ("dns.NS", &["ns1.host.com", "ns2.host.com"]),
            ("mail.DMARC", &["v=DMARC1; p=reject"]),
            ("dns.TXT", &["google-site-verification=1"]),
        ]);
        let new = host(&[
            ("dns.MX", &["10 a.x.org", "20 c.evil.org"]),
            ("dns.NS", &["ns1.host.com", "ns2.host.com"]),
            ("mail.DMARC", &["v=DMARC1; p=none"]),
            ("dns.TXT", &[]),
        ]);
        assert_eq!(
            compare(&old, &new),
            [
                Change::Added { key: "dns.MX".into(), values: s(&["20 c.evil.org"]) },
                Change::Removed { key: "dns.MX".into(), values: s(&["20 b.x.org"]) },
                Change::Changed { key: "dns.TXT".into(), old: s(&["google-site-verification=1"]), new: vec![] },
                Change::Changed { key: "mail.DMARC".into(), old: s(&["v=DMARC1; p=reject"]), new: s(&["v=DMARC1; p=none"]) },
            ]
        );
    }

    #[test]
    fn a_mail_server_is_told_once() {
        let at = |mx: &str, state: &str| host(&[("dns.MX", &["10 a.org", mx]), ("dns.MX hosts", &["a.org: exists", state])]);
        let old = at("20 b.org", "b.org: exists");
        assert!(compare(&old, &at("20 c.org", "c.org: exists")).iter().all(|c| c.key() == "dns.MX"));
        let gone = compare(&old, &at("20 b.org", "b.org: does not exist"));
        assert_eq!(gone, [Change::Added { key: "dns.MX hosts".into(), values: s(&["b.org: does not exist"]) }]);
    }

    #[test]
    fn what_was_not_asked_this_time_stays_accepted() {
        let old = host(&[("reg.registrar", &["Shop"]), ("mail.DKIM a", &["v=DKIM1"]), ("dns.MX", &["10 a.org"])]);
        let h = accept(Some(&old), &host(&[]));
        assert!(h.get("reg.registrar").is_some() && h.get("mail.DKIM a").is_some() && h.get("dns.MX").is_none());
    }

    #[test]
    fn addresses_seen_before_are_not_new() {
        let mut old = host(&[("dns.A", &["1.1.1.1", "1.1.1.2"])]);
        old.known_addresses = s(&["1.1.1.3"]);
        // CDN rotation within known addresses
        assert_eq!(compare(&old, &host(&[("dns.A", &["1.1.1.3"])])), []);
        // a never-seen address
        assert_eq!(
            compare(&old, &host(&[("dns.A", &["1.1.1.1", "6.6.6.6"])])),
            [Change::Added { key: "dns.A".into(), values: s(&["6.6.6.6"]) }]
        );
        // every address gone
        assert_eq!(compare(&old, &host(&[("dns.A", &[])])), [Change::Removed { key: "dns.A".into(), values: s(&["1.1.1.1", "1.1.1.2"]) }]);
    }

    fn cert(fp: &str, issuer: &str, names: &[&str], until: &str) -> Host {
        host(&[
            ("tls.certificate", &[fp]),
            ("tls.issuer", &[issuer]),
            ("tls.names", names),
            ("tls.key", &[&format!("key-{fp}")]),
            ("tls.valid until", &[until]),
            ("tls.trust", &["trusted"]),
        ])
    }

    #[test]
    fn renewal_is_quiet_new_authority_is_not() {
        let old = cert("aa", "C=US, O=Let's Encrypt, CN=R10", &["x.org"], "2027-01-01T00:00:00Z");
        let new = cert("bb", "C=US, O=Let's Encrypt, CN=R11", &["x.org"], "2027-03-01T00:00:00Z");
        let d = compare(&old, &new);
        assert_eq!(
            d,
            [Change::Renewed {
                key: "tls.certificate".into(),
                old_until: "2027-01-01T00:00:00Z".into(),
                new_until: "2027-03-01T00:00:00Z".into()
            }]
        );
        assert!(!d[0].counts());
        // another authority
        let other = cert("cc", "C=US, O=Shady CA, CN=X1", &["x.org"], "2027-03-01T00:00:00Z");
        let d = compare(&old, &other);
        assert!(d.iter().any(|c| matches!(c, Change::Changed { key, .. } if key == "tls.issuer")), "{d:?}");
        assert!(d.iter().any(|c| matches!(c, Change::Changed { key, .. } if key == "tls.certificate")));
        // more names
        let more = cert("dd", "C=US, O=Let's Encrypt, CN=R11", &["x.org", "y.org"], "2027-03-01T00:00:00Z");
        let d = compare(&old, &more);
        assert!(d.iter().any(|c| matches!(c, Change::Added { key, .. } if key == "tls.names")), "{d:?}");
        assert!(!d.iter().any(|c| matches!(c, Change::Renewed { .. })));
    }

    #[test]
    fn unreachable_is_unchecked_never_removed() {
        let old = cert("aa", "O=LE", &["x.org"], "2027-01-01T00:00:00Z");
        let mut new = host(&[]);
        new.set("tls.certificate", Fact::Unchecked("timed out".into()));
        let d = compare(&old, &new);
        assert!(d.iter().all(|c| matches!(c, Change::Unchecked { .. })), "{d:?}");
        assert!(d.iter().all(|c| !c.counts()));
        assert_eq!(d.len(), 1, "one reason, told once");
        // DNS failure for the whole name
        let mut new = Host::new("x.org");
        new.set("dns.name", Fact::Unchecked("DNS: timed out".into()));
        let d = compare(&host(&[("dns.MX", &["10 a.x.org"])]), &new);
        assert!(d.iter().all(|c| matches!(c, Change::Unchecked { .. })), "{d:?}");
        assert_eq!(d.len(), 1);
    }

    #[test]
    fn addresses_behind_the_same_cname_only_move() {
        let at = |cname: &str, a: &str| host(&[("dns.CNAME", &[cname]), ("dns.A", &[a])]);
        let old = at("x.cdn.example", "1.1.1.1");
        let c = compare(&old, &at("x.cdn.example", "2.2.2.2"));
        assert_eq!(c, [Change::Moved { key: "dns.A".into(), values: s(&["2.2.2.2"]) }]);
        assert!(!c[0].counts());
        assert_eq!(compare(&old, &at("other.example", "2.2.2.2")).iter().filter(|c| c.counts()).count(), 2);
    }

    #[test]
    fn what_was_not_known_is_learned_quietly() {
        let mut old = host(&[("dns.MX", &["10 a.x.org"])]);
        old.set("web.Server", Fact::Unchecked("timed out".into()));
        let new = host(&[
            ("dns.MX", &["10 b.x.org"]),
            ("web.Server", &["nginx"]),
            ("reg.expires", &["2027-01-01T00:00:00Z"]),
            ("mail.DKIM google", &[]),
        ]);
        let learned: Vec<String> = compare(&old, &new).iter().filter(|c| !c.counts()).map(|c| c.key().to_string()).collect();
        assert_eq!(learned, ["reg.expires", "web.Server"]);
        learn(&mut old, &new);
        assert_eq!(old.get("dns.MX").unwrap(), ["10 a.x.org"], "a change is not accepted");
        assert_eq!(compare(&old, &new).len(), 1);
        // told at another name this time
        assert_eq!(compare(&host(&[("reg.expires", &["2027-01-01T00:00:00Z"])]), &host(&[])), []);
    }

    #[test]
    fn a_domain_paid_for_longer_is_quiet_and_shorter_is_not() {
        let at = |d: &str| host(&[("reg.expires", &[d]), ("reg.registrar", &["Shop"])]);
        let c = compare(&at("2027-01-01T00:00:00Z"), &at("2028-01-01T00:00:00Z"));
        assert!(matches!(&c[..], [Change::Renewed { key, .. }] if key == "reg.expires"));
        assert!(compare(&at("2028-01-01T00:00:00Z"), &at("2027-01-01T00:00:00Z"))[0].counts());
    }

    #[test]
    fn a_page_that_moved_to_another_site_is_one_change() {
        let old = host(&[("web.https", &["https://x.org/ 200"]), ("web.CSP", &["default-src 'self'"]), ("web.Server", &["nginx"])]);
        let new = host(&[("web.https", &["https://x.org/ 302 -> https://y.example/ (outside)"])]);
        let c = compare(&old, &new);
        assert_eq!(c.len(), 1, "{c:?}");
        assert_eq!(c[0].key(), "web.https");
        // once accepted, nothing is left to report
        assert_eq!(compare(&accept(Some(&old), &new), &new), []);
    }

    #[test]
    fn accept_keeps_what_could_not_be_checked() {
        let mut old = cert("aa", "O=LE", &["x.org"], "2027-01-01T00:00:00Z");
        old.set("dns.A", Fact::values(s(&["1.1.1.1"])));
        old.known_addresses = s(&["9.9.9.9"]);
        let mut new = host(&[("dns.A", &["2.2.2.2"])]);
        new.set("tls.certificate", Fact::Unchecked("timed out".into()));
        let b = accept(Some(&old), &new);
        assert_eq!(b.get("tls.certificate").unwrap(), ["aa"]);
        assert_eq!(b.get("tls.issuer").unwrap(), ["O=LE"]);
        assert_eq!(b.get("dns.A").unwrap(), ["2.2.2.2"]);
        assert_eq!(b.known_addresses, s(&["2.2.2.2", "1.1.1.1", "9.9.9.9"]));
        assert_eq!(compare(&b, &new).iter().filter(|c| c.counts()).count(), 0);
    }
}
