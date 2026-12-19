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
    /// That page was not reached, for this reason.
    Unknown(String),
}

/// Records the headers as facts. A page that was not reached is "could not check", never
/// "none": a missing header and an unreachable page must not look alike.
pub fn set_facts(h: &mut Host, page: &Page) {
    let one = |v: &Option<String>| Fact::values(v.iter().cloned().collect());
    let facts: [Fact; 8] = match page {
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

/// The sources of one CSP directive, by directive name (the first one, as browsers do).
fn directive<'a>(csp: &'a str, name: &str) -> Option<Vec<&'a str>> {
    csp.split([';', ','])
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .find_map(|d| {
            let mut t = d.split_whitespace();
            t.next()
                .filter(|n| n.eq_ignore_ascii_case(name))
                .map(|_| t.collect())
        })
}

/// What is weak about the policy, in plain words; empty when nothing is. Several policies
/// (several headers, joined with ", ") are all enforced, so only what every one of them
/// allows is weak.
pub fn csp_weaknesses(csp: &str) -> Vec<&'static str> {
    let mut each = csp.split(',').map(weaknesses_of_one);
    let first = each.next().unwrap_or_default();
    let rest: Vec<Vec<&'static str>> = each.collect();
    first
        .into_iter()
        .filter(|w| rest.iter().all(|r| r.contains(w)))
        .collect()
}

/// What is weak about one policy. Looks only at where scripts may come from (`script-src`,
/// else `default-src`), because that is what stops injected script from running.
fn weaknesses_of_one(csp: &str) -> Vec<&'static str> {
    let Some(src) = directive(csp, "script-src").or_else(|| directive(csp, "default-src")) else {
        return vec!["it does not limit where scripts come from (no script-src or default-src)"];
    };
    let has = |s: &str| src.iter().any(|t| t.eq_ignore_ascii_case(s));
    // A nonce, a hash or strict-dynamic makes browsers ignore 'unsafe-inline'.
    let guarded = has("'strict-dynamic'")
        || src.iter().any(|t| {
            let t = t.to_ascii_lowercase();
            t.starts_with("'nonce-")
                || t.starts_with("'sha256-")
                || t.starts_with("'sha384-")
                || t.starts_with("'sha512-")
        });
    let mut v = Vec::new();
    if has("'unsafe-inline'") && !guarded {
        v.push("it allows inline scripts ('unsafe-inline')");
    }
    if has("'unsafe-eval'") {
        v.push("it allows eval ('unsafe-eval')");
    }
    if ["*", "http:", "https:", "data:"].iter().any(|s| has(s)) {
        v.push("it allows scripts from any site (*, http:, https: or data:)");
    }
    v
}

/// Whether the page may not be shown inside someone else's frame (clickjacking).
pub fn frame_protected(frame_options: Option<&str>, csp: Option<&str>) -> bool {
    frame_options.is_some_and(|v| !v.trim().is_empty())
        || csp.is_some_and(|c| directive(c, "frame-ancestors").is_some())
}

/// A Server or X-Powered-By value that names a version (`nginx/1.18.0`, `PHP/7.4.3`): it tells
/// anyone which known flaws to try.
pub fn names_a_version(v: &str) -> bool {
    v.chars().any(|c| c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::Cookie;

    #[test]
    fn weak_and_strong_policies() {
        assert_eq!(
            csp_weaknesses("default-src 'self'; img-src *"),
            Vec::<&str>::new()
        );
        assert_eq!(
            csp_weaknesses("img-src 'self'"),
            ["it does not limit where scripts come from (no script-src or default-src)"]
        );
        assert_eq!(
            csp_weaknesses("script-src 'self' 'unsafe-inline' 'unsafe-eval' https:").len(),
            3
        );
        // a nonce, hash or strict-dynamic makes browsers ignore 'unsafe-inline'
        assert!(csp_weaknesses("script-src 'nonce-abc' 'unsafe-inline'").is_empty());
        assert!(csp_weaknesses("script-src 'sha256-abc' 'unsafe-inline'").is_empty());
        assert!(csp_weaknesses("script-src 'strict-dynamic' 'unsafe-inline'").is_empty());
        // script-src wins over default-src
        assert!(csp_weaknesses("default-src *; script-src 'self'").is_empty());
        // several headers joined with ", " are all enforced: the strict one holds
        assert_eq!(csp_weaknesses("default-src 'self', script-src *").len(), 0);
        assert_eq!(csp_weaknesses("script-src *, script-src *").len(), 1);
        assert_eq!(csp_weaknesses("img-src *, default-src 'self'").len(), 0);
        assert_eq!(csp_weaknesses("DEFAULT-SRC 'UNSAFE-INLINE'").len(), 1);
    }

    #[test]
    fn framing() {
        assert!(frame_protected(Some("DENY"), None));
        assert!(frame_protected(
            None,
            Some("default-src 'self'; frame-ancestors 'none'")
        ));
        assert!(!frame_protected(None, Some("default-src 'self'")));
        assert!(!frame_protected(Some("  "), None));
        assert!(!frame_protected(None, None));
    }

    #[test]
    fn versions() {
        assert!(names_a_version("nginx/1.18.0 (Ubuntu)"));
        assert!(names_a_version("PHP/7.4.3"));
        assert!(!names_a_version("cloudflare"));
        assert!(!names_a_version("nginx"));
    }

    #[test]
    fn facts_for_each_kind_of_answer() {
        let mut h = Host::new("x.org");
        set_facts(&mut h, &Page::NoHttps);
        assert!(KEYS.iter().all(|k| h.facts[*k] == Fact::none()));
        set_facts(&mut h, &Page::Unknown("the page answered 503".into()));
        assert!(
            KEYS.iter()
                .all(|k| matches!(h.facts[*k], Fact::Unchecked(_)))
        );
        let s = Security {
            csp: Some("default-src 'self'".into()),
            server: Some("nginx".into()),
            cookies: vec![
                Cookie {
                    name: "sid".into(),
                    secure: true,
                    http_only: true,
                    same_site: Some("Lax".into()),
                },
                Cookie {
                    name: "t".into(),
                    secure: false,
                    http_only: false,
                    same_site: None,
                },
            ],
            ..Security::default()
        };
        set_facts(&mut h, &Page::Seen(s));
        assert_eq!(h.get("web.CSP").unwrap(), ["default-src 'self'"]);
        assert_eq!(
            h.get("web.X-Frame-Options").unwrap(),
            <[String; 0]>::default()
        );
        assert_eq!(
            h.get("web.cookies").unwrap(),
            ["sid: Secure; HttpOnly; SameSite=Lax", "t: no flags"]
        );
    }
}
