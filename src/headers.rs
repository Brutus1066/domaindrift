//! The response headers that tell a browser how to treat a page (Content-Security-Policy,
//! X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy), what the
//! server says about itself (Server, X-Powered-By) and the flags of the cookies it sets.
//!
//! They become facts like any other, so a header that was there and is gone shows up as a
//! change against the baseline, and the rules below judge what is there now. Only names and
//! flags of cookies are kept, never their values.

use crate::model::{Fact, Host};
use crate::net::Security;

/// The facts this module sets, in the order they are shown.
pub const KEYS: [&str; 8] = [
    "web.CSP",
    "web.X-Frame-Options",
    "web.X-Content-Type-Options",
    "web.Referrer-Policy",
    "web.Permissions-Policy",
    "web.Server",
    "web.X-Powered-By",
    "web.cookies",
];

/// What was learned about the headers of a name's page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Page {
    /// There is no HTTPS server, so there are no headers to judge.
    NoHttps,
    /// The headers of the page the https:// chain ends on.
    Seen(Security),
    /// The name has no page of its own: it leads to another site, or answers "not found" or
    /// "not allowed". A lasting state, not a failed check.
    NotHere,
    /// That page was not reached, for this reason.
    Unknown(String),
}

/// Whether an HSTS header switches HSTS on: `max-age=0` switches it off.
pub fn hsts_is_on(value: &str) -> bool {
    let age = value.split(';').filter_map(|p| p.split_once('=')).find(|(k, _)| k.trim().eq_ignore_ascii_case("max-age"));
    age.and_then(|(_, v)| v.trim().trim_matches('"').parse::<u64>().ok()).is_some_and(|age| age > 0)
}

/// Records the headers as facts. A page that was not reached is "could not check", never
/// "none": a missing header and an unreachable page must not look alike.
pub fn set_facts(h: &mut Host, page: &Page) {
    let one = |v: &Option<String>| Fact::values(v.iter().cloned().collect());
    let facts: [Fact; 8] = match page {
        Page::NotHere => return,
        Page::NoHttps => std::array::from_fn(|_| Fact::none()),
        Page::Unknown(why) => std::array::from_fn(|_| Fact::Unchecked(why.clone())),
        Page::Seen(s) => [
            one(&s.csp),
            one(&s.frame_options),
            one(&s.content_type_options),
            one(&s.referrer_policy),
            one(&s.permissions_policy),
            one(&s.server),
            one(&s.powered_by),
            Fact::values(s.cookies.iter().map(|c| c.show()).collect()),
        ],
    };
    for (k, f) in KEYS.iter().zip(facts) {
        h.set(k, f);
    }
}

pub use kindware_core::headers::{csp_weaknesses, frame_protected, names_a_version};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::Cookie;

    #[test]
    fn hsts() {
        assert!(hsts_is_on("includeSubDomains; Max-Age=\"31536000\""));
        assert!(!hsts_is_on("max-age=0; includeSubDomains") && !hsts_is_on("includeSubDomains"));
    }

    #[test]
    fn facts_for_each_kind_of_answer() {
        let mut h = Host::new("x.org");
        set_facts(&mut h, &Page::NoHttps);
        assert!(KEYS.iter().all(|k| h.facts[*k] == Fact::none()));
        set_facts(&mut h, &Page::Unknown("the page answered 503".into()));
        assert!(KEYS.iter().all(|k| matches!(h.facts[*k], Fact::Unchecked(_))));
        let s = Security {
            csp: Some("default-src 'self'".into()),
            server: Some("nginx".into()),
            cookies: vec![
                Cookie { name: "sid".into(), secure: true, http_only: true, same_site: Some("Lax".into()) },
                Cookie { name: "t".into(), secure: false, http_only: false, same_site: None },
            ],
            ..Security::default()
        };
        set_facts(&mut h, &Page::Seen(s));
        assert_eq!(h.get("web.CSP").unwrap(), ["default-src 'self'"]);
        assert_eq!(h.get("web.X-Frame-Options").unwrap(), <[String; 0]>::default());
        assert_eq!(h.get("web.cookies").unwrap(), ["sid: Secure; HttpOnly; SameSite=Lax", "t: no flags"]);
    }
}
