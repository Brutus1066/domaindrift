//! SPF (RFC 7208) and DMARC (RFC 9989) records and MTA-STS policies (RFC 8461), read the way
//! mail servers read them.

use std::collections::BTreeMap;

/// What follows `version` at the start of a record, in any case.
fn after<'a>(txt: &'a str, version: &str) -> Option<&'a str> {
    let (start, rest) = txt.trim_start().split_at_checked(version.len())?;
    start.eq_ignore_ascii_case(version).then_some(rest)
}

/// The TXT strings that are SPF records: `v=spf1` followed by a space or nothing.
pub fn is_spf(txt: &str) -> bool {
    after(txt, "v=spf1").is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
}

pub fn is_dmarc(txt: &str) -> bool {
    after(txt, "v=DMARC1").map(str::trim_start).is_some_and(|rest| rest.is_empty() || rest.starts_with(';'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spf {
    /// The qualifier of `all` ('+', '-', '~', '?'), if there is one.
    pub all: Option<char>,
    /// Terms that make a DNS query (include, a, mx, ptr, exists, redirect), with the domain
    /// for `include:` and `redirect=` (the others count, but need no record of their own).
    pub lookups: Vec<(String, Option<String>)>,
    /// Errors that make receivers treat the record as broken (permerror).
    pub errors: Vec<String>,
    /// Weaknesses worth knowing.
    pub notes: Vec<String>,
}

pub fn parse_spf(record: &str) -> Spf {
    let mut s = Spf { all: None, lookups: Vec::new(), errors: Vec::new(), notes: Vec::new() };
    let mut redirect = None;
    for term in record.split_whitespace().skip(1) {
        // Modifiers: name=value (the name is letters, digits, '-', '_', '.').
        if let Some((name, value)) = term.split_once('=')
            && !name.contains(':')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            match name.to_ascii_lowercase().as_str() {
                "redirect" => {
                    if redirect.is_some() {
                        s.errors.push("redirect= appears more than once".into());
                    }
                    redirect = Some(value.to_ascii_lowercase());
                }
                "exp" => {}
                _ => {} // unknown modifiers are ignored (RFC 7208 6)
            }
            continue;
        }
        let (q, rest) = match term.chars().next() {
            Some(c @ ('+' | '-' | '~' | '?')) => (c, &term[1..]),
            _ => ('+', term),
        };
        let (name, arg) = match rest.find([':', '/']) {
            Some(i) => (&rest[..i], Some(&rest[i..])),
            None => (rest, None),
        };
        let domain = arg.and_then(|a| a.strip_prefix(':')).map(|d| d.split('/').next().unwrap_or(d).to_ascii_lowercase());
        match name.to_ascii_lowercase().as_str() {
            "all" => {
                if arg.is_some() {
                    s.errors.push(format!("`{term}`: all takes no value"));
                }
                if s.all.is_none() {
                    s.all = Some(q);
                }
            }
            "include" | "exists" => match domain {
                Some(d) if !d.is_empty() => {
                    let n = name.to_ascii_lowercase();
                    let target = (n == "include").then_some(d);
                    s.lookups.push((n, target));
                }
                _ => s.errors.push(format!("`{term}` needs a domain")),
            },
            "a" | "mx" => s.lookups.push((name.to_ascii_lowercase(), None)),
            "ptr" => {
                s.lookups.push(("ptr".into(), None));
                s.notes.push("`ptr` is slow and unreliable; RFC 7208 says not to use it".into());
            }
            "ip4" | "ip6" => {
                if domain.is_none_or(|d| d.is_empty()) {
                    s.errors.push(format!("`{term}` needs an address"));
                }
            }
            _ => s.errors.push(format!("`{term}` is not an SPF mechanism")),
        }
    }
    // redirect= is used only when there is no `all` (RFC 7208 6.1).
    if let Some(r) = redirect
        && s.all.is_none()
    {
        s.lookups.push(("redirect".into(), Some(r)));
    }
    s
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dmarc {
    pub tags: BTreeMap<String, String>,
    pub errors: Vec<String>,
}

impl Dmarc {
    /// The policy receivers apply to the domain itself, or, `below` it, to its subdomains
    /// (`sp`, else `p`). `t=y` asks them to go one step lower (RFC 9989 4.7).
    pub fn policy(&self, below: bool) -> Option<&str> {
        let tag = |k: &str| self.tags.get(k).map(String::as_str);
        let policy = if below { tag("sp").or(tag("p")) } else { tag("p") }?;
        Some(match (policy, tag("t")) {
            ("reject", Some("y")) => "quarantine",
            ("quarantine", Some("y")) => "none",
            (p, _) => p,
        })
    }
}

pub fn parse_dmarc(record: &str) -> Dmarc {
    let mut d = Dmarc { tags: BTreeMap::new(), errors: Vec::new() };
    for (i, part) in record.split(';').enumerate() {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((k, v)) = part.split_once('=') else {
            d.errors.push(format!("`{part}` is not a tag=value pair"));
            continue;
        };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().to_string());
        if i == 0 && k != "v" {
            d.errors.push("the record must start with v=DMARC1".into());
        }
        // Only the policies and flags are compared; addresses keep their letters.
        let v = if matches!(k.as_str(), "sp" | "np" | "t" | "psd") { v.to_ascii_lowercase() } else { v };
        d.tags.entry(k).or_insert(v);
    }
    if d.tags.get("sp").is_some_and(|p| !matches!(p.as_str(), "none" | "quarantine" | "reject")) {
        d.errors.push(format!("sp={} is not none, quarantine or reject", d.tags["sp"]));
    }
    match d.tags.get("p").map(|p| p.to_ascii_lowercase()) {
        Some(p) if matches!(p.as_str(), "none" | "quarantine" | "reject") => {
            d.tags.insert("p".into(), p);
        }
        Some(p) => d.errors.push(format!("p={p} is not none, quarantine or reject")),
        // RFC 9989 4.10.1: without p but with a valid rua, receivers act as if p=none.
        None if d.tags.contains_key("rua") => {
            d.tags.insert("p".into(), "none".into());
        }
        None => d.errors.push("the p= tag (the policy) is missing".into()),
    }
    d
}

/// The record that covers a subdomain without one of its own, from those found above it, the
/// nearest first (RFC 9989 4.10.2): the top-most one, unless `psd=` says where to stop.
pub fn covering(above: &[(String, String)]) -> Option<&(String, String)> {
    for (i, found) in above.iter().enumerate() {
        match parse_dmarc(&found.1).tags.get("psd").map(String::as_str) {
            Some("n") => return Some(found),
            // A registry's record. The domain below it, when it has one, comes first.
            Some("y") => {
                let is_below = |(name, _): &&(String, String)| name.split_once('.').is_some_and(|(_, up)| up == found.0);
                return i.checked_sub(1).and_then(|b| above.get(b)).filter(is_below).or(Some(found));
            }
            _ => {}
        }
    }
    above.last()
}

/// An MTA-STS policy: which mail servers other servers may deliver to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StsPolicy {
    /// `enforce`, `testing` or `none`.
    pub mode: String,
    pub mx: Vec<String>,
}

impl StsPolicy {
    /// `*.example.com` stands for exactly one more label.
    pub fn allows(&self, host: &str) -> bool {
        self.mx.iter().any(|p| match p.strip_prefix("*.") {
            Some(domain) => host.split_once('.').is_some_and(|(_, up)| up == domain),
            None => p == host,
        })
    }
}

pub fn parse_sts(text: &str) -> Result<StsPolicy, String> {
    let fields: Vec<(&str, String)> = text
        .lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim(), v.trim().trim_end_matches('.').to_ascii_lowercase()))
        .collect();
    let first = |name: &str| fields.iter().find(|(k, _)| *k == name).map(|(_, v)| v.clone());
    if first("version").as_deref() != Some("stsv1") {
        return Err("it has no version: STSv1".into());
    }
    let mode =
        first("mode").filter(|m| matches!(m.as_str(), "enforce" | "testing" | "none")).ok_or("its mode is not enforce, testing or none")?;
    if first("max_age").and_then(|a| a.parse::<u32>().ok()).is_none() {
        return Err("it has no max_age".into());
    }
    let mx: Vec<String> = fields.iter().filter(|(k, _)| *k == "mx").map(|(_, v)| v.clone()).collect();
    if mx.is_empty() && mode != "none" {
        return Err("it names no mail server (mx)".into());
    }
    Ok(StsPolicy { mode, mx })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spf_detection() {
        assert!(is_spf("v=spf1 -all"));
        assert!(is_spf("V=SPF1"));
        assert!(!is_spf("v=spf10 -all"));
        assert!(!is_spf("google-site-verification=x"));
        assert!(is_dmarc("v=DMARC1; p=none"));
        assert!(is_dmarc("v=DMARC1 ;p=reject"));
        assert!(!is_dmarc("v=DMARC10; p=none"));
        // cutting these after 6 or 8 bytes would cut a letter in two
        assert!(!is_spf("Köln ü über alles"));
        assert!(!is_spf("v=spfé"));
        assert!(!is_dmarc("v=DMARé; p=none"));
    }

    #[test]
    fn spf_terms() {
        let s = parse_spf("v=spf1 ip4:1.2.3.0/24 a mx:mail.x.org/24 include:_spf.google.com ~all redirect=other.org");
        assert_eq!(s.all, Some('~'));
        let kinds: Vec<&str> = s.lookups.iter().map(|l| l.0.as_str()).collect();
        // redirect is ignored when there is an `all`
        assert_eq!(kinds, ["a", "mx", "include"]);
        assert_eq!(s.lookups[2].1.as_deref(), Some("_spf.google.com"));
        assert!(s.errors.is_empty(), "{:?}", s.errors);

        let s = parse_spf("v=spf1 include:a.org redirect=b.org");
        assert_eq!(s.all, None);
        assert_eq!(s.lookups[1], ("redirect".into(), Some("b.org".into())));

        let s = parse_spf("v=spf1 +all");
        assert_eq!(s.all, Some('+'));
        let s = parse_spf("v=spf1 ip4 include: foo -all ptr");
        assert_eq!(s.errors.len(), 3, "{:?}", s.errors);
        assert_eq!(s.notes.len(), 1);
        assert_eq!(s.all, Some('-'));
        // an unknown modifier is fine
        assert!(parse_spf("v=spf1 foo=bar -all").errors.is_empty());
    }

    #[test]
    fn dmarc_tags() {
        let d = parse_dmarc("v=DMARC1; p=Reject; rua=mailto:x@y.org; pct=100");
        assert!(d.errors.is_empty(), "{:?}", d.errors);
        assert_eq!(d.policy(false), Some("reject"));
        let d = parse_dmarc("v=DMARC1; rua=mailto:x@y.org");
        assert_eq!(d.policy(false), Some("none"));
        let d = parse_dmarc("v=DMARC1; p=maybe; sp=perhaps");
        assert_eq!(d.errors.len(), 2, "{:?}", d.errors);
        let d = parse_dmarc("v=DMARC1; p=reject; sp=Quarantine; T=Y");
        assert_eq!((d.policy(false), d.policy(true)), (Some("quarantine"), Some("none")));
        assert_eq!(parse_dmarc("v=DMARC1; p=reject").policy(true), Some("reject"));
        let d = parse_dmarc("p=none; v=DMARC1");
        assert!(!d.errors.is_empty());
        assert!(!parse_dmarc("v=DMARC1").errors.is_empty());
    }

    #[test]
    fn the_record_that_covers_a_subdomain() {
        let found = |v: &[(&str, &str)]| {
            let above: Vec<(String, String)> = v.iter().map(|(n, r)| (n.to_string(), format!("v=DMARC1; {r}"))).collect();
            covering(&above).map(|(n, _)| n.clone())
        };
        assert_eq!(found(&[]), None);
        assert_eq!(found(&[("b.x.org", "p=none"), ("x.org", "p=reject")]).as_deref(), Some("x.org"));
        assert_eq!(found(&[("b.x.org", "p=none; psd=n"), ("x.org", "p=reject")]).as_deref(), Some("b.x.org"));
        assert_eq!(found(&[("x.gov.uk", "p=none"), ("gov.uk", "p=reject; psd=y")]).as_deref(), Some("x.gov.uk"));
        assert_eq!(found(&[("a.x.gov.uk", "p=none"), ("gov.uk", "p=reject; psd=y")]).as_deref(), Some("gov.uk"));
    }

    #[test]
    fn mta_sts_policies() {
        let p = parse_sts("version: STSv1\r\nmode: enforce\r\nmx: Mail.x.org\r\nmx: *.mx.host.example\r\nmax_age: 604800\r\n").unwrap();
        assert_eq!(p.mode, "enforce");
        assert!(p.allows("mail.x.org") && p.allows("a.mx.host.example"));
        assert!(!p.allows("mx.host.example") && !p.allows("a.b.mx.host.example") && !p.allows("x.org"));
        assert!(parse_sts("<html>not found</html>").is_err());
        assert!(parse_sts("version: STSv1\nmode: enforce\nmax_age: 1\n").unwrap_err().contains("mx"));
        assert!(parse_sts("version: STSv1\nmode: none\nmax_age: 1\n").unwrap().mx.is_empty());
    }
}
