//! What changed since the accepted baseline.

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
    /// The certificate was replaced by one from the same organization for the same names.
    Renewed {
        old_until: String,
        new_until: String,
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
            | Change::Unchecked { key, .. } => key,
            Change::Renewed { .. } => "tls.certificate",
        }
    }
    /// Counts as a change (exit code 2): everything but a renewal and "could not check".
    pub fn counts(&self) -> bool {
        !matches!(self, Change::Renewed { .. } | Change::Unchecked { .. })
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
const RENEWAL: [&str; 5] = [
    "tls.certificate",
    "tls.valid from",
    "tls.valid until",
    "tls.key",
    "tls.subject",
];

fn is_address(key: &str) -> bool {
    key == "dns.A" || key == "dns.AAAA"
}

/// The organization (O=) of a distinguished name, else the whole name. Authorities rotate
/// their intermediate certificates (Let's Encrypt R10/R11), so only the organization counts.
pub fn organization(dn: &str) -> &str {
    dn.split(", ")
        .find_map(|p| p.strip_prefix("O="))
        .unwrap_or(dn)
}

pub fn compare(old: &Host, new: &Host) -> Vec<Change> {
    let mut out = Vec::new();
    let unchecked_areas: BTreeSet<&str> = new
        .facts
        .iter()
        .filter(|(_, f)| matches!(f, Fact::Unchecked(_)))
        .map(|(k, _)| model::area(k))
        .collect();
    let name_unknown = matches!(new.facts.get("dns.name"), Some(Fact::Unchecked(_)));

    // Renewal: same organization, same names, only dates, key and serial changed.
    let same = |k: &str| old.get(k) == new.get(k);
    let issuer_org = |h: &Host| {
        h.get("tls.issuer")
            .and_then(|v| v.first())
            .map(|s| organization(s).to_string())
    };
    let cert_changed = old.get("tls.certificate").is_some()
        && new.get("tls.certificate").is_some()
        && !same("tls.certificate");
    let renewed = cert_changed
        && issuer_org(old) == issuer_org(new)
        && same("tls.names")
        && old
            .get("tls.certificate")
            .is_some_and(|v| v.len() == 1 && !v[0].starts_with("no "))
        && new
            .get("tls.certificate")
            .is_some_and(|v| v.len() == 1 && !v[0].starts_with("no "));
    if renewed {
        let until = |h: &Host| {
            h.get("tls.valid until")
                .and_then(|v| v.first().cloned())
                .unwrap_or_default()
        };
        out.push(Change::Renewed {
            old_until: until(old),
            new_until: until(new),
        });
    }

    let keys: BTreeSet<&String> = old.facts.keys().chain(new.facts.keys()).collect();
    for key in keys {
        if renewed && (RENEWAL.contains(&key.as_str()) || key == "tls.issuer") {
            continue;
        }
        let o = old.facts.get(key);
        let n = new.facts.get(key);
        match (o, n) {
            (_, Some(Fact::Unchecked(why))) => out.push(Change::Unchecked {
                key: key.clone(),
                why: why.clone(),
            }),
            (Some(Fact::Unchecked(_)), Some(Fact::Values(nv))) => {
                // Not known before: say what it is now only if something is there.
                if !nv.is_empty() {
                    out.push(Change::Added {
                        key: key.clone(),
                        values: nv.clone(),
                    });
                }
            }
            (Some(Fact::Values(ov)), None) => {
                if name_unknown || unchecked_areas.contains(model::area(key)) {
                    out.push(Change::Unchecked {
                        key: key.clone(),
                        why: "not reached this time".into(),
                    });
                } else if !ov.is_empty() {
                    out.push(Change::Removed {
                        key: key.clone(),
                        values: ov.clone(),
                    });
                }
            }
            (None, Some(Fact::Values(nv))) => {
                if !nv.is_empty() {
                    out.push(Change::Added {
                        key: key.clone(),
                        values: nv.clone(),
                    });
                }
            }
            (Some(Fact::Values(ov)), Some(Fact::Values(nv))) if ov != nv => {
                if is_address(key) {
                    let known: BTreeSet<&String> = ov.iter().chain(&old.known_addresses).collect();
                    let added: Vec<String> =
                        nv.iter().filter(|a| !known.contains(a)).cloned().collect();
                    if !added.is_empty() {
                        out.push(Change::Added {
                            key: key.clone(),
                            values: added,
                        });
                    }
                    if nv.is_empty() {
                        out.push(Change::Removed {
                            key: key.clone(),
                            values: ov.clone(),
                        });
                    }
                } else if ov.len() <= 1 && nv.len() <= 1 {
                    out.push(Change::Changed {
                        key: key.clone(),
                        old: ov.clone(),
                        new: nv.clone(),
                    });
                } else {
                    let added: Vec<String> =
                        nv.iter().filter(|v| !ov.contains(v)).cloned().collect();
                    let removed: Vec<String> =
                        ov.iter().filter(|v| !nv.contains(v)).cloned().collect();
                    if !added.is_empty() {
                        out.push(Change::Added {
                            key: key.clone(),
                            values: added,
                        });
                    }
                    if !removed.is_empty() {
                        out.push(Change::Removed {
                            key: key.clone(),
                            values: removed,
                        });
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
            organization(old.first().map_or("", |s| s))
                != organization(new.first().map_or("", |s| s))
        }
        _ => true,
    });
    out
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
                    matches!(new.facts.get("dns.name"), Some(Fact::Unchecked(_)))
                        || new.facts.iter().any(|(nk, nf)| {
                            matches!(nf, Fact::Unchecked(_)) && model::area(nk) == model::area(k)
                        })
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
    fn identical_and_reordered_is_no_change() {
        let a = host(&[
            ("dns.MX", &["10 a.x.org", "20 b.x.org"]),
            ("dns.A", &["1.1.1.1"]),
        ]);
        let b = host(&[
            ("dns.MX", &["20 b.x.org", "10 a.x.org"]),
            ("dns.A", &["1.1.1.1"]),
        ]);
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
                Change::Added {
                    key: "dns.MX".into(),
                    values: s(&["20 c.evil.org"])
                },
                Change::Removed {
                    key: "dns.MX".into(),
                    values: s(&["20 b.x.org"])
                },
                Change::Changed {
                    key: "dns.TXT".into(),
                    old: s(&["google-site-verification=1"]),
                    new: vec![]
                },
                Change::Changed {
                    key: "mail.DMARC".into(),
                    old: s(&["v=DMARC1; p=reject"]),
                    new: s(&["v=DMARC1; p=none"])
                },
            ]
        );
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
            [Change::Added {
                key: "dns.A".into(),
                values: s(&["6.6.6.6"])
            }]
        );
        // every address gone
        assert_eq!(
            compare(&old, &host(&[("dns.A", &[])])),
            [Change::Removed {
                key: "dns.A".into(),
                values: s(&["1.1.1.1", "1.1.1.2"])
            }]
        );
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
        let old = cert(
            "aa",
            "C=US, O=Let's Encrypt, CN=R10",
            &["x.org"],
            "2027-01-01T00:00:00Z",
        );
        let new = cert(
            "bb",
            "C=US, O=Let's Encrypt, CN=R11",
            &["x.org"],
            "2027-03-01T00:00:00Z",
        );
        let d = compare(&old, &new);
        assert_eq!(
            d,
            [Change::Renewed {
                old_until: "2027-01-01T00:00:00Z".into(),
                new_until: "2027-03-01T00:00:00Z".into()
            }]
        );
        assert!(!d[0].counts());
        // another authority
        let other = cert(
            "cc",
            "C=US, O=Shady CA, CN=X1",
            &["x.org"],
            "2027-03-01T00:00:00Z",
        );
        let d = compare(&old, &other);
        assert!(
            d.iter()
                .any(|c| matches!(c, Change::Changed { key, .. } if key == "tls.issuer")),
            "{d:?}"
        );
        assert!(
            d.iter()
                .any(|c| matches!(c, Change::Changed { key, .. } if key == "tls.certificate"))
        );
        // more names
        let more = cert(
            "dd",
            "C=US, O=Let's Encrypt, CN=R11",
            &["x.org", "y.org"],
            "2027-03-01T00:00:00Z",
        );
        let d = compare(&old, &more);
        assert!(
            d.iter()
                .any(|c| matches!(c, Change::Added { key, .. } if key == "tls.names")),
            "{d:?}"
        );
        assert!(!d.iter().any(|c| matches!(c, Change::Renewed { .. })));
    }

    #[test]
    fn unreachable_is_unchecked_never_removed() {
        let old = cert("aa", "O=LE", &["x.org"], "2027-01-01T00:00:00Z");
        let mut new = host(&[]);
        new.set("tls.certificate", Fact::Unchecked("timed out".into()));
        let d = compare(&old, &new);
        assert!(
            d.iter().all(|c| matches!(c, Change::Unchecked { .. })),
            "{d:?}"
        );
        assert!(d.iter().all(|c| !c.counts()));
        assert_eq!(d.len(), 6);
        // DNS failure for the whole name
        let mut new = Host::new("x.org");
        new.set("dns.name", Fact::Unchecked("DNS: timed out".into()));
        let d = compare(&host(&[("dns.MX", &["10 a.x.org"])]), &new);
        assert!(
            d.iter().all(|c| matches!(c, Change::Unchecked { .. })),
            "{d:?}"
        );
        assert_eq!(d.len(), 2);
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
