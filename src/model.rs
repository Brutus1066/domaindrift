//! What was seen for each name. Every fact is either a set of values (possibly empty: "none")
//! or "could not check" with the reason. Facts are plain strings so that a baseline stays
//! readable and comparable across versions.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SCHEMA: u32 = 1;

/// One observation. `Values` is sorted and without duplicates; empty means "none".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fact {
    Values(Vec<String>),
    Unchecked(String),
}

impl Fact {
    pub fn values(mut v: Vec<String>) -> Fact {
        v.sort();
        v.dedup();
        Fact::Values(v)
    }
    pub fn one(v: impl Into<String>) -> Fact {
        Fact::Values(vec![v.into()])
    }
    pub fn none() -> Fact {
        Fact::Values(Vec::new())
    }
    pub fn ok(&self) -> Option<&[String]> {
        match self {
            Fact::Values(v) => Some(v),
            Fact::Unchecked(_) => None,
        }
    }
}

/// A value without the parts that are new on every visit and say nothing about the site: what
/// follows `?` in an address (a sign-in page puts a fresh token there) and the nonce in a
/// Content-Security-Policy. Otherwise every check would find a change, and a token would be
/// kept in the baseline and shown in reports.
pub fn steady(key: &str, value: &str) -> String {
    fn word(w: &str) -> String {
        if let Some(rest) = w.strip_prefix("'nonce-") {
            let after = rest.find('\'').map_or("", |i| &rest[i + 1..]);
            return format!("'nonce-...'{after}");
        }
        match w.split_once('?') {
            Some((address, query)) if !query.is_empty() && query != "..." => {
                format!("{address}?...")
            }
            _ => w.to_string(),
        }
    }
    let words = |s: &str| s.split(' ').map(word).collect::<Vec<_>>().join(" ");
    match key {
        "web.http" | "web.https" => words(value),
        // `;` ends a directive, so it is never part of an address here
        "web.CSP" => value.split(';').map(words).collect::<Vec<_>>().join(";"),
        _ => value.to_string(),
    }
}

/// The area a fact belongs to: its key's prefix, such as `dns` in `dns.MX`.
pub fn area(key: &str) -> &str {
    key.split('.').next().unwrap_or(key)
}

/// Shown names of the areas.
pub fn area_label(a: &str) -> &'static str {
    match a {
        "dns" => "DNS",
        "mail" => "Mail",
        "tls" => "Certificate",
        "reg" => "Registration",
        "web" => "Web",
        _ => "Other",
    }
}

/// The part of a key after the area, for display.
pub fn short(key: &str) -> &str {
    key.split_once('.').map_or(key, |(_, k)| k)
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Host {
    pub name: String,
    pub facts: BTreeMap<String, Fact>,
    /// Addresses accepted at any time (A and AAAA), newest first: a change to one of these is
    /// not new. Only in baselines.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_addresses: Vec<String>,
}

impl Host {
    pub fn new(name: &str) -> Host {
        Host { name: name.to_string(), ..Host::default() }
    }
    pub fn get(&self, key: &str) -> Option<&[String]> {
        self.facts.get(key).and_then(Fact::ok)
    }
    pub fn set(&mut self, key: &str, f: Fact) {
        let f = match f {
            Fact::Values(v) => Fact::Values(v.iter().map(|v| steady(key, v)).collect()),
            f => f,
        };
        self.facts.insert(key.to_string(), f);
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub schema: u32,
    pub tool: String,
    pub version: String,
    /// RFC 3339, UTC.
    pub collected_at: String,
    pub hosts: Vec<Host>,
}

impl Snapshot {
    pub fn new(collected_at: String, hosts: Vec<Host>) -> Snapshot {
        Snapshot { schema: SCHEMA, tool: "domaindrift".into(), version: env!("CARGO_PKG_VERSION").into(), collected_at, hosts }
    }
    pub fn host(&self, name: &str) -> Option<&Host> {
        self.hosts.iter().find(|h| h.name == name)
    }
}

/// How many accepted addresses are remembered per name.
pub const KNOWN_ADDRESSES: usize = 64;

/// A name as people give it: also as a web address, and with letters such as `ü`.
pub fn name_from(input: &str) -> Result<String, String> {
    let rest = input.trim();
    let rest = rest.split_once("://").map_or(rest, |(_, r)| r);
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit_once(':').filter(|(_, port)| port.parse::<u16>().is_ok()).map_or(host, |(h, _)| h);
    if host.is_ascii() {
        return normalize_name(host);
    }
    normalize_name(&idna::domain_to_ascii(host).map_err(|_| format!("`{input}` is not a host name"))?)
}

/// Lower-case, without the final dot, and checked for the characters a host name may have.
pub fn normalize_name(s: &str) -> Result<String, String> {
    let n = s.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = !n.is_empty()
        && n.len() <= 253
        && n.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                && !l.starts_with('-')
                && !l.ends_with('-')
        });
    if !ok {
        return Err(format!("`{s}` is not a host name"));
    }
    if n.parse::<std::net::IpAddr>().is_ok() || n.split('.').all(|l| l.chars().all(|c| c.is_ascii_digit())) {
        return Err(format!("`{s}` is an address: give a name"));
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(normalize_name("WWW.Example.COM.").unwrap(), "www.example.com");
        assert!(normalize_name("1.2.3.4").is_err());
        assert!(normalize_name("bad name.com").is_err());
        assert!(normalize_name("-x.com").is_err());
        assert!(normalize_name("").is_err());
        assert_eq!(normalize_name("_dmarc.x.org").unwrap(), "_dmarc.x.org");
        for (given, name) in [
            ("https://WWW.x.org:8443/a?b#c", "www.x.org"),
            ("x.org/", "x.org"),
            ("Bücher.example", "xn--bcher-kva.example"),
            ("x.org.", "x.org"),
        ] {
            assert_eq!(name_from(given).unwrap(), name);
        }
        for bad in ["https://", "[::1]", "http://10.0.0.1/", "a b", "ü ü.de"] {
            assert!(name_from(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn facts_round_trip_and_sort() {
        let mut h = Host::new("x.org");
        h.set("dns.A", Fact::values(vec!["2.2.2.2".into(), "1.1.1.1".into(), "1.1.1.1".into()]));
        h.set("tls.certificate", Fact::Unchecked("timeout".into()));
        assert_eq!(h.get("dns.A").unwrap(), ["1.1.1.1", "2.2.2.2"]);
        assert_eq!(h.get("tls.certificate"), None);
        let s = Snapshot::new("2026-12-13T00:00:00Z".into(), vec![h]);
        let j = serde_json::to_string(&s).unwrap();
        assert!(j.contains(r#""unchecked":"timeout""#), "{j}");
        let back: Snapshot = serde_json::from_str(&j).unwrap();
        assert_eq!(back, s);
        assert_eq!(area("dns.A"), "dns");
        assert_eq!(short("mail.SPF lookups"), "SPF lookups");
    }

    #[test]
    fn parts_that_differ_on_every_visit_are_left_out() {
        for (key, v, want) in [
            (
                "web.https",
                "https://x.org/ 302 -> https://login.example/in?kid=1&meta=tok (outside the names checked, not followed)",
                "https://x.org/ 302 -> https://login.example/in?... (outside the names checked, not followed)",
            ),
            ("web.http", "http://x.org/ 200", "http://x.org/ 200"),
            (
                "web.CSP",
                "script-src 'nonce-aB3/+=' 'self'; report-uri https://r.example/c?m=tok;default-src 'none'",
                "script-src 'nonce-...' 'self'; report-uri https://r.example/c?...;default-src 'none'",
            ),
            ("dns.TXT", "what? yes?no", "what? yes?no"),
        ] {
            assert_eq!(steady(key, v), want);
            assert_eq!(steady(key, want), want, "a second time changes nothing");
        }
    }
}
