//! SPF (RFC 7208) and DMARC (RFC 7489) records, parsed the way receiving mail servers read them.

use std::collections::BTreeMap;

/// The TXT strings that are SPF records: `v=spf1` followed by a space or nothing.
pub fn is_spf(txt: &str) -> bool {
    let t = txt.trim_start();
    t.len() >= 6
        && t[..6].eq_ignore_ascii_case("v=spf1")
        && t[6..].chars().next().is_none_or(|c| c == ' ')
}

pub fn is_dmarc(txt: &str) -> bool {
    let t = txt.trim_start();
    t.len() >= 8 && t[..8].eq_ignore_ascii_case("v=DMARC1") && {
        let rest = t[8..].trim_start();
        rest.is_empty() || rest.starts_with(';')
    }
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
    let mut s = Spf {
        all: None,
        lookups: Vec::new(),
        errors: Vec::new(),
        notes: Vec::new(),
    };
    let mut redirect = None;
    for term in record.split_whitespace().skip(1) {
        // Modifiers: name=value (the name is letters, digits, '-', '_', '.').
        if let Some((name, value)) = term.split_once('=')
            && !name.contains(':')
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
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
        let domain = arg
            .and_then(|a| a.strip_prefix(':'))
            .map(|d| d.split('/').next().unwrap_or(d).to_ascii_lowercase());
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
                s.notes
                    .push("`ptr` is slow and unreliable; RFC 7208 says not to use it".into());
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
    /// The policy receivers apply: `p`, or "none" when only reports are asked for.
    pub fn policy(&self) -> Option<&str> {
        self.tags.get("p").map(String::as_str)
    }
}

pub fn parse_dmarc(record: &str) -> Dmarc {
    let mut d = Dmarc {
        tags: BTreeMap::new(),
        errors: Vec::new(),
    };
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
        d.tags.entry(k).or_insert(v);
    }
    match d.tags.get("p").map(|p| p.to_ascii_lowercase()) {
        Some(p) if matches!(p.as_str(), "none" | "quarantine" | "reject") => {
            d.tags.insert("p".into(), p);
        }
        Some(p) => d
            .errors
            .push(format!("p={p} is not none, quarantine or reject")),
        // RFC 7489 6.6.3: without p but with a valid rua, receivers act as if p=none.
        None if d.tags.contains_key("rua") => {
            d.tags.insert("p".into(), "none".into());
        }
        None => d.errors.push("the p= tag (the policy) is missing".into()),
    }
    if let Some(pct) = d.tags.get("pct")
        && !pct.parse::<u8>().is_ok_and(|n| n <= 100)
    {
        d.errors.push(format!("pct={pct} is not 0 to 100"));
    }
    d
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
    }

    #[test]
    fn spf_terms() {
        let s = parse_spf(
            "v=spf1 ip4:1.2.3.0/24 a mx:mail.x.org/24 include:_spf.google.com ~all redirect=other.org",
        );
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
        assert_eq!(d.policy(), Some("reject"));
        let d = parse_dmarc("v=DMARC1; rua=mailto:x@y.org");
        assert_eq!(d.policy(), Some("none"));
        let d = parse_dmarc("v=DMARC1; p=maybe; pct=150");
        assert_eq!(d.errors.len(), 2, "{:?}", d.errors);
        let d = parse_dmarc("p=none; v=DMARC1");
        assert!(!d.errors.is_empty());
        assert!(!parse_dmarc("v=DMARC1").errors.is_empty());
    }
}
