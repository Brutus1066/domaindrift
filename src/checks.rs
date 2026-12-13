//! Problems in what a name looks like now, independent of any baseline. Every rule reads only
//! facts, so the same rules judge a live check, a saved snapshot and the demo.

use crate::mail;
use crate::model::Host;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub id: &'static str,
    pub severity: Severity,
    pub title: String,
    pub why: String,
    pub fix: String,
    /// The fact it is about, such as `mail.SPF`.
    pub fact: &'static str,
}

fn f(
    id: &'static str,
    severity: Severity,
    fact: &'static str,
    title: impl Into<String>,
    why: impl Into<String>,
    fix: impl Into<String>,
) -> Finding {
    Finding {
        id,
        severity,
        title: title.into(),
        why: why.into(),
        fix: fix.into(),
        fact,
    }
}

/// Seconds since 1970 of an RFC 3339 time.
fn epoch(s: &str) -> Option<i64> {
    s.parse::<jiff::Timestamp>().ok().map(|t| t.as_second())
}

pub fn check(h: &Host, now: i64) -> Vec<Finding> {
    let mut v = Vec::new();
    let has = |k: &str| h.get(k).is_some_and(|x| !x.is_empty());

    if h.get("dns.name") == Some(&["does not exist".to_string()][..]) {
        v.push(f(
            "dns.no-name",
            Severity::High,
            "dns.name",
            "The name does not exist",
            "DNS says this name does not exist (NXDOMAIN): nothing at it can be reached.",
            "Check the spelling, or whether the domain has expired or its records were removed.",
        ));
        return v;
    }

    // DNS
    for t in h.get("dns.CNAME target").unwrap_or_default() {
        if let Some(target) = t.strip_suffix(": does not exist") {
            v.push(f(
                "dns.dangling-cname",
                Severity::High,
                "dns.CNAME target",
                format!("Points to {target}, which does not exist"),
                "A CNAME to a name nobody holds can be taken over: whoever creates that name (a cloud app, a bucket, an expired domain) serves content on your name, with your cookies.",
                "Remove the CNAME, or create the target again.",
            ));
        }
    }
    for t in h.get("dns.MX hosts").unwrap_or_default() {
        if let Some(mx) = t.strip_suffix(": does not exist") {
            v.push(f(
                "dns.mx-missing",
                Severity::Medium,
                "dns.MX hosts",
                format!("Mail server {mx} does not exist"),
                "Senders try every MX host; one that does not exist delays mail, and if its domain is free anyone can register it and receive your mail.",
                "Remove the MX record or point it at a mail server that exists.",
            ));
        }
    }
    if has("dns.SOA") && h.get("dns.CAA").is_some_and(<[String]>::is_empty) {
        v.push(f(
            "dns.no-caa",
            Severity::Info,
            "dns.CAA",
            "No CAA record",
            "Any certificate authority may issue certificates for this domain. A CAA record limits that to the ones you use.",
            "Add CAA records for your certificate authorities, such as 0 issue \"letsencrypt.org\".",
        ));
    }

    // Mail
    let spf = h.get("mail.SPF").unwrap_or_default();
    let mx = h.get("dns.MX").unwrap_or_default();
    let null_mx = mx.len() == 1 && mx[0].split_whitespace().nth(1) == Some(".");
    if spf.len() > 1 {
        v.push(f(
            "mail.spf-many",
            Severity::High,
            "mail.SPF",
            "More than one SPF record",
            "With two v=spf1 records receivers stop with an error (permerror) and SPF protects nothing.",
            "Merge them into one record.",
        ));
    }
    if let [one] = spf {
        let s = mail::parse_spf(one);
        match s.all {
            Some('+') => v.push(f(
                "mail.spf-pass-all",
                Severity::High,
                "mail.SPF",
                "SPF allows every server to send as this domain (+all)",
                "+all says every server on the internet may send mail for this domain.",
                "End the record with -all (or ~all while testing).",
            )),
            Some('?') | None if s.lookups.iter().all(|l| l.0 != "redirect") => v.push(f(
                "mail.spf-neutral",
                Severity::Low,
                "mail.SPF",
                "SPF does not say what to do with other servers",
                "Without -all or ~all (or with ?all), mail from any other server gets a neutral result and is not rejected by SPF.",
                "End the record with -all, or ~all.",
            )),
            _ => {}
        }
    }
    if let Some([n]) = h.get("mail.SPF lookups")
        && n.parse::<usize>().is_ok_and(|n| n > 10)
    {
        v.push(f(
            "mail.spf-lookups",
            Severity::High,
            "mail.SPF lookups",
            format!("SPF needs {n} DNS lookups; the limit is 10"),
            "Receivers stop at 10 lookups (include, a, mx, ptr, exists, redirect, counted through every include) and treat the record as broken (permerror).",
            "Remove includes you no longer use, or replace some with ip4:/ip6: ranges.",
        ));
    }
    let problems: Vec<&String> = h
        .get("mail.SPF problems")
        .unwrap_or_default()
        .iter()
        .filter(|p| !p.contains("ptr"))
        .collect();
    if !problems.is_empty() {
        let permerror = problems
            .iter()
            .any(|p| !p.contains("more than once") && !p.contains("macro"));
        v.push(f(
            "mail.spf-broken",
            if permerror {
                Severity::High
            } else {
                Severity::Low
            },
            "mail.SPF problems",
            "The SPF record has errors",
            problems
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("; "),
            "Fix the terms named; receivers treat a broken record as no protection.",
        ));
    }
    let sends = !spf.is_empty() || (!mx.is_empty() && !null_mx);
    let dmarc = h.get("mail.DMARC");
    match dmarc {
        Some([]) if sends => v.push(f(
            "mail.no-dmarc",
            Severity::Medium,
            "mail.DMARC",
            "No DMARC record",
            "Without DMARC, receivers have no policy for mail that fails SPF and DKIM, so others can send mail that appears to come from this domain. Gmail and Yahoo require it from bulk senders.",
            "Add a TXT record at _dmarc with v=DMARC1; p=none; rua=mailto:... to start, then move to quarantine or reject.",
        )),
        Some([one]) => {
            let d = mail::parse_dmarc(one);
            if !d.errors.is_empty() {
                v.push(f(
                    "mail.dmarc-broken",
                    Severity::Medium,
                    "mail.DMARC",
                    "The DMARC record has errors",
                    d.errors.join("; "),
                    "Fix the record; receivers ignore one they cannot read.",
                ));
            } else if d.policy() == Some("none") {
                v.push(f(
                    "mail.dmarc-none",
                    Severity::Low,
                    "mail.DMARC",
                    "DMARC only reports (p=none)",
                    "Mail that fails DMARC is still delivered; p=none is for collecting reports first.",
                    "When the reports show only your own servers, move to p=quarantine, then p=reject.",
                ));
            }
        }
        Some(many) if many.len() > 1 => v.push(f(
            "mail.dmarc-many",
            Severity::High,
            "mail.DMARC",
            "More than one DMARC record",
            "With two v=DMARC1 records receivers ignore DMARC for this domain.",
            "Keep one record.",
        )),
        _ => {}
    }
    for (k, val) in &h.facts {
        if let (Some(sel), Some(vals)) = (k.strip_prefix("mail.DKIM "), val.ok())
            && vals.is_empty()
        {
            v.push(f(
                "mail.dkim-missing",
                Severity::Medium,
                "mail.DKIM",
                format!("No DKIM key for selector {sel}"),
                "The selector you listed has no key, so mail signed with it fails DKIM.",
                "Publish the key, or remove the selector from the list if it is no longer used.",
            ));
        }
    }

    // Certificate
    if let Some([t]) = h.get("tls.trust")
        && let Some(why) = t.strip_prefix("not trusted: ")
    {
        v.push(f(
            "tls.untrusted",
            Severity::High,
            "tls.trust",
            "Browsers refuse this certificate",
            format!("{why}."),
            "Install a certificate from a public authority that covers this name, with its intermediate certificates.",
        ));
    }
    if let Some([until]) = h.get("tls.valid until")
        && let Some(t) = epoch(until)
    {
        let days = (t - now).div_euclid(86_400);
        let date = &until[..10];
        if t <= now {
            // Already in tls.trust ("expired"); said again only if trust was not judged.
            if !h
                .get("tls.trust")
                .is_some_and(|x| x.iter().any(|s| s.contains("expired")))
            {
                v.push(f(
                    "tls.expired",
                    Severity::High,
                    "tls.valid until",
                    format!("The certificate expired on {date}"),
                    "Browsers refuse it.",
                    "Renew it, and check why automatic renewal did not run.",
                ));
            }
        } else if days < 14 {
            v.push(f(
                "tls.expiring",
                Severity::High,
                "tls.valid until",
                format!("The certificate expires in {days} days ({date})"),
                "Automatic renewal normally happens 30 days before; this one is late.",
                "Renew it now, and check why automatic renewal did not run.",
            ));
        } else if days < 30 {
            v.push(f(
                "tls.expiring",
                Severity::Medium,
                "tls.valid until",
                format!("The certificate expires in {days} days ({date})"),
                "Automatic renewal normally happens 30 days before expiry.",
                "Check that renewal is set up and working.",
            ));
        }
    }

    // Web
    if let Some([chain]) = h.get("web.http")
        && !chain.starts_with("no ")
    {
        let last = chain.rsplit(" -> ").next().unwrap_or(chain);
        let ends_https = last.starts_with("https://")
            && last
                .rsplit(' ')
                .next()
                .and_then(|s| s.parse::<u16>().ok())
                .is_some_and(|s| s < 400);
        let leaves = last.contains("not followed") && last.starts_with("https://");
        if !ends_https && !leaves {
            v.push(f(
                "web.no-https-redirect",
                Severity::Medium,
                "web.http",
                "http:// does not lead to https://",
                format!("Visitors who type the name land on plain HTTP, which anyone on their network can read and change: {chain}."),
                "Redirect every http:// request to https:// (301).",
            ));
        }
    }
    let https_ok = h
        .get("web.https")
        .is_some_and(|c| c.first().is_some_and(|c| !c.starts_with("no ")));
    if https_ok && h.get("web.HSTS").is_some_and(<[String]>::is_empty) {
        v.push(f(
            "web.no-hsts",
            Severity::Low,
            "web.HSTS",
            "No HSTS header",
            "Without Strict-Transport-Security, a browser's first request can still go over plain HTTP and be redirected elsewhere.",
            "Send Strict-Transport-Security: max-age=31536000 (and includeSubDomains when every subdomain has HTTPS).",
        ));
    }
    v.sort_by(|a, b| a.severity.cmp(&b.severity).then_with(|| a.id.cmp(b.id)));
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Fact;

    fn host(facts: &[(&str, &[&str])]) -> Host {
        let mut h = Host::new("x.org");
        h.set("dns.name", Fact::one("exists"));
        for (k, v) in facts {
            h.set(k, Fact::values(v.iter().map(|s| s.to_string()).collect()));
        }
        h
    }

    const NOW: i64 = 1_800_000_000; // 2027-01-15

    fn ids(h: &Host) -> Vec<(&'static str, Severity)> {
        check(h, NOW)
            .into_iter()
            .map(|f| (f.id, f.severity))
            .collect()
    }

    #[test]
    fn a_well_set_domain_is_clean() {
        let h = host(&[
            ("dns.SOA", &["primary ns1.x.org, contact hostmaster.x.org"]),
            ("dns.CAA", &["0 issue \"letsencrypt.org\""]),
            ("dns.MX", &["10 mx.x.org"]),
            ("dns.MX hosts", &["mx.x.org: exists"]),
            ("mail.SPF", &["v=spf1 mx -all"]),
            ("mail.SPF lookups", &["1"]),
            ("mail.SPF problems", &[]),
            ("mail.DMARC", &["v=DMARC1; p=reject; rua=mailto:d@x.org"]),
            ("tls.trust", &["trusted"]),
            ("tls.valid until", &["2027-03-01T00:00:00Z"]),
            ("web.http", &["http://x.org/ 301 -> https://x.org/ 200"]),
            ("web.https", &["https://x.org/ 200"]),
            ("web.HSTS", &["max-age=31536000"]),
        ]);
        assert_eq!(ids(&h), []);
    }

    #[test]
    fn dns_problems() {
        let h = host(&[
            ("dns.CNAME", &["old-app.herokuapp.com"]),
            (
                "dns.CNAME target",
                &["old-app.herokuapp.com: does not exist"],
            ),
            ("dns.MX", &["10 mx.gone.org", "20 mx.x.org"]),
            (
                "dns.MX hosts",
                &["mx.gone.org: does not exist", "mx.x.org: exists"],
            ),
            ("dns.SOA", &["primary a, contact b"]),
            ("dns.CAA", &[]),
            ("mail.DMARC", &["v=DMARC1; p=reject"]),
        ]);
        assert_eq!(
            ids(&h),
            [
                ("dns.dangling-cname", Severity::High),
                ("dns.mx-missing", Severity::Medium),
                ("dns.no-caa", Severity::Info)
            ]
        );
        // CAA is judged only at a zone's top (it has an SOA)
        let h = host(&[("dns.CAA", &[])]);
        assert_eq!(ids(&h), []);
        let mut gone = Host::new("x.org");
        gone.set("dns.name", Fact::one("does not exist"));
        assert_eq!(ids(&gone), [("dns.no-name", Severity::High)]);
    }

    #[test]
    fn mail_problems() {
        let h = host(&[("mail.SPF", &["v=spf1 +all"]), ("mail.DMARC", &[])]);
        assert_eq!(
            ids(&h),
            [
                ("mail.spf-pass-all", Severity::High),
                ("mail.no-dmarc", Severity::Medium)
            ]
        );
        let h = host(&[
            ("mail.SPF", &["v=spf1 include:a.org"]),
            ("mail.SPF lookups", &["12"]),
            (
                "mail.SPF problems",
                &["include:a.org has no SPF record (permerror)"],
            ),
            ("mail.DMARC", &["v=DMARC1; p=none"]),
        ]);
        assert_eq!(
            ids(&h),
            [
                ("mail.spf-broken", Severity::High),
                ("mail.spf-lookups", Severity::High),
                ("mail.dmarc-none", Severity::Low),
                ("mail.spf-neutral", Severity::Low),
            ]
        );
        // 11 is over the limit, exactly 10 is fine
        let h = host(&[
            ("mail.SPF", &["v=spf1 mx -all"]),
            ("mail.SPF lookups", &["11"]),
            ("mail.DMARC", &["v=DMARC1; p=reject"]),
        ]);
        assert_eq!(ids(&h), [("mail.spf-lookups", Severity::High)]);
        // redirect= decides instead of all
        let h = host(&[
            ("mail.SPF", &["v=spf1 redirect=_spf.x.org"]),
            ("mail.SPF lookups", &["10"]),
            ("mail.DMARC", &["v=DMARC1; p=quarantine"]),
        ]);
        assert_eq!(ids(&h), []);
        // two records of each
        let h = host(&[
            ("mail.SPF", &["v=spf1 -all", "v=spf1 mx -all"]),
            ("mail.DMARC", &["v=DMARC1; p=none", "v=DMARC1; p=reject"]),
        ]);
        assert_eq!(
            ids(&h),
            [
                ("mail.dmarc-many", Severity::High),
                ("mail.spf-many", Severity::High)
            ]
        );
        // no mail at all: no DMARC finding; null MX also counts as no mail
        assert_eq!(ids(&host(&[("mail.DMARC", &[])])), []);
        assert_eq!(ids(&host(&[("dns.MX", &["0 ."]), ("mail.DMARC", &[])])), []);
        assert_eq!(
            ids(&host(&[("dns.MX", &["10 mx.x.org"]), ("mail.DMARC", &[])])),
            [("mail.no-dmarc", Severity::Medium)]
        );
        // a selector listed but without key
        let h = host(&[("mail.DKIM google", &[])]);
        assert_eq!(ids(&h), [("mail.dkim-missing", Severity::Medium)]);
        // a loop or macro alone is not a permerror
        let h = host(&[(
            "mail.SPF problems",
            &["include:a.org is included more than once (or loops)"],
        )]);
        assert_eq!(ids(&h), [("mail.spf-broken", Severity::Low)]);
    }

    #[test]
    fn certificate_dates_and_trust() {
        let day = 86_400;
        let at = |s: i64| crate::collect::rfc3339(NOW + s);
        let until = |s: i64| host(&[("tls.trust", &["trusted"]), ("tls.valid until", &[&at(s)])]);
        assert_eq!(ids(&until(30 * day)), []);
        assert_eq!(ids(&until(29 * day)), [("tls.expiring", Severity::Medium)]);
        assert_eq!(ids(&until(14 * day)), [("tls.expiring", Severity::Medium)]);
        assert_eq!(
            ids(&until(13 * day + 1)),
            [("tls.expiring", Severity::High)]
        );
        assert_eq!(ids(&until(-1)), [("tls.expired", Severity::High)]);
        let h = host(&[
            ("tls.trust", &["not trusted: the certificate expired"]),
            ("tls.valid until", &[&at(-day)]),
        ]);
        assert_eq!(ids(&h), [("tls.untrusted", Severity::High)]);
    }

    #[test]
    fn web_problems() {
        let h = host(&[
            ("web.http", &["http://x.org/ 200"]),
            ("web.https", &["https://x.org/ 200"]),
            ("web.HSTS", &[]),
        ]);
        assert_eq!(
            ids(&h),
            [
                ("web.no-https-redirect", Severity::Medium),
                ("web.no-hsts", Severity::Low)
            ]
        );
        // a redirect to an https site outside the names checked is fine
        let h = host(&[(
            "web.http",
            &[
                "http://x.org/ 301 -> https://shop.example/ (outside the names checked, not followed)",
            ],
        )]);
        assert_eq!(ids(&h), []);
        // redirect to https that then fails
        let h = host(&[("web.http", &["http://x.org/ 301 -> https://x.org/ 503"])]);
        assert_eq!(ids(&h), [("web.no-https-redirect", Severity::Medium)]);
        // no web server at all: nothing to judge
        let h = host(&[
            ("web.http", &["no HTTP (port 80 refused)"]),
            ("web.https", &["no HTTPS (port 443 refused)"]),
            ("web.HSTS", &[]),
        ]);
        assert_eq!(ids(&h), []);
    }
}
