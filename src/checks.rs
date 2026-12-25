//! Problems in what a name looks like now, independent of any baseline. Every rule reads only
//! facts, so the same rules judge a live check, a saved snapshot and the demo.

use crate::headers;
use crate::mail;
use crate::model::Host;
use serde::Serialize;

pub use kindware_core::Severity;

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

impl Finding {
    /// The same finding in the shape every Kindware tool uses, about the name it was found on.
    /// The detail is the title and the advice; the id of the check is the kind.
    pub fn to_core(&self, name: &str) -> kindware_core::Finding {
        kindware_core::Finding::new(self.severity, self.id, name, format!("{}. {}", self.title, self.fix))
    }
}

fn f(
    id: &'static str,
    severity: Severity,
    fact: &'static str,
    title: impl Into<String>,
    why: impl Into<String>,
    fix: impl Into<String>,
) -> Finding {
    Finding { id, severity, title: title.into(), why: why.into(), fix: fix.into(), fact }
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

    registration(h, now, &mut v);

    // DNS
    for t in h.get("dns.CNAME target").unwrap_or_default() {
        if let Some((target, _)) = missing_target(t) {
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
        if let Some((mx, free)) = missing_target(t) {
            v.push(f(
                "dns.mx-missing",
                if free.is_some() { Severity::High } else { Severity::Medium },
                "dns.MX hosts",
                match free {
                    Some(domain) => format!("Mail server {mx} does not exist, and anyone can register {domain}"),
                    None => format!("Mail server {mx} does not exist"),
                },
                "Senders try every MX host; one that does not exist delays mail, and if its domain is free anyone can register it and receive your mail.",
                "Remove the MX record or point it at a mail server that exists.",
            ));
        }
    }
    for t in h.get("dns.NS hosts").unwrap_or_default() {
        if let Some((ns, free)) = missing_target(t) {
            v.push(f(
                "dns.ns-missing",
                Severity::High,
                "dns.NS hosts",
                match free {
                    Some(domain) => format!("Name server {ns} does not exist, and anyone can register {domain}"),
                    None => format!("Name server {ns} does not exist"),
                },
                "Some of the questions about this domain go to a server that is not there. Whoever gets that name decides what this domain points to.",
                "Remove it from the name servers, both in the zone and at your registrar.",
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
    let problems: Vec<&String> = h.get("mail.SPF problems").unwrap_or_default().iter().filter(|p| !p.contains("ptr")).collect();
    if !problems.is_empty() {
        let permerror = problems.iter().any(|p| !p.contains("macro"));
        let free: Vec<&str> = problems.iter().filter_map(|p| p.strip_suffix(" is not registered")?.rsplit(", ").next()).collect();
        v.push(f(
            "mail.spf-broken",
            if permerror { Severity::High } else { Severity::Low },
            "mail.SPF problems",
            match free.first() {
                Some(domain) => format!("Anyone who registers {domain} may send mail as this domain"),
                None => "The SPF record has errors".into(),
            },
            problems.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("; "),
            "Fix the terms named; receivers treat a broken record as no protection.",
        ));
    }
    let sends = !spf.is_empty() || (!mx.is_empty() && !null_mx);
    let dmarc = h.get("mail.DMARC");
    match dmarc {
        // Receivers use the record of the domain above it.
        Some([]) if has("mail.DMARC above") => {
            if let Some([above]) = h.get("mail.DMARC above")
                && let Some((domain, record)) = above.split_once(": ")
                && sends
                && mail::parse_dmarc(record).policy(true) == Some("none")
            {
                v.push(f(
                    "mail.dmarc-none",
                    Severity::Low,
                    "mail.DMARC above",
                    format!("DMARC of {domain} only reports for this name"),
                    "Mail that fails DMARC is still delivered.",
                    format!("When the reports show only your own servers, set sp=quarantine or sp=reject in the record of {domain}."),
                ));
            }
        }
        Some([]) if sends && h.facts.get("mail.DMARC above").is_none_or(|f| f.ok().is_some()) => v.push(f(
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
            } else if d.policy(false) == Some("none") {
                v.push(f(
                    "mail.dmarc-none",
                    Severity::Low,
                    "mail.DMARC",
                    match d.tags.get("t").map(String::as_str) {
                        Some("y") if d.tags["p"] != "none" => "DMARC only reports (t=y, a test)",
                        _ => "DMARC only reports (p=none)",
                    },
                    "Mail that fails DMARC is still delivered; this is for collecting reports first.",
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
    mta_sts(h, mx, null_mx, &mut v);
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
        let date = until.get(..10).unwrap_or(until);
        let from = h.get("tls.valid from").and_then(|v| epoch(v.first()?));
        // Already in tls.trust ("expired"); said again only if trust was not judged.
        let is_said = h.get("tls.trust").is_some_and(|x| x.iter().any(|s| s.contains("expired")));
        if t <= now && !is_said {
            v.push(f(
                "tls.expired",
                Severity::High,
                "tls.valid until",
                format!("The certificate expired on {date}"),
                "Browsers refuse it.",
                "Renew it, and check why automatic renewal did not run.",
            ));
        }
        if let Some(severity) = renewal(t - now, from.map_or(365 * 86_400, |from| t - from)).filter(|_| t > now) {
            v.push(f(
                "tls.expiring",
                severity,
                "tls.valid until",
                format!("The certificate expires in {} ({date})", time_left(t - now)),
                "Automatic renewal should have replaced it by now: programs renew when a third of its life is left.",
                "Renew it now, and check why automatic renewal did not run.",
            ));
        }
    }

    // Web
    if let Some([chain]) = h.get("web.http")
        && !chain.starts_with("no ")
    {
        let last = chain.rsplit(" -> ").next().unwrap_or(chain);
        let ends_https =
            last.starts_with("https://") && last.rsplit(' ').next().and_then(|s| s.parse::<u16>().ok()).is_some_and(|s| s < 400);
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
    let https_ok = h.get("web.https").is_some_and(|c| c.first().is_some_and(|c| !c.starts_with("no ")));
    if https_ok && h.get("web.HSTS").is_some_and(|v| !v.iter().any(|v| headers::hsts_is_on(v))) {
        v.push(f(
            "web.no-hsts",
            Severity::Low,
            "web.HSTS",
            if has("web.HSTS") { "HSTS is switched off" } else { "No HSTS header" },
            "Without Strict-Transport-Security, a browser's first request can still go over plain HTTP and be redirected elsewhere.",
            "Send Strict-Transport-Security: max-age=31536000 (and includeSubDomains when every subdomain has HTTPS).",
        ));
    }
    if https_ok {
        header_findings(h, &mut v);
    }
    // worst first
    v.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.id.cmp(b.id)));
    v
}

/// `(name, the domain to register)` from what `dns.MX hosts` and the like say about a target
/// that does not exist.
fn missing_target(t: &str) -> Option<(&str, Option<&str>)> {
    let (name, state) = t.split_once(": ")?;
    let rest = state.strip_prefix("does not exist")?;
    Some((name, rest.strip_prefix(", ").and_then(|r| r.strip_suffix(" is not registered"))))
}

/// How long a renewal has been due when a certificate still has `left` seconds of its `life`.
/// Programs renew with a third of the life left, which is 30 days for one of 90 days, 15 for
/// one of 45 and 2 for one of 6. A year-long one is not late before its last month.
fn renewal(left: i64, life: i64) -> Option<Severity> {
    const DAY: i64 = 86_400;
    if left < (life * 15 / 100).min(14 * DAY) {
        Some(Severity::High)
    } else if left < (life * 3 / 10).min(30 * DAY) {
        Some(Severity::Medium)
    } else {
        None
    }
}

/// `3 days`, or hours when there are fewer than two days left.
fn time_left(seconds: i64) -> String {
    match seconds / 3600 {
        1 => "1 hour".into(),
        hours if hours < 48 => format!("{hours} hours"),
        hours => format!("{} days", hours / 24),
    }
}

fn registration(h: &Host, now: i64, v: &mut Vec<Finding>) {
    const DAY: i64 = 86_400;
    let domain = h.get("reg.domain").and_then(|d| d.first()).map_or("The domain", String::as_str);
    let status = h.get("reg.status").unwrap_or_default();
    let is = |s: &str| status.iter().any(|x| x == s);
    let leaving = ["redemption period", "pending delete"].into_iter().find(|s| is(s));
    if let Some(state) = leaving {
        v.push(f(
            "reg.deleting",
            Severity::High,
            "reg.status",
            format!("{domain} is being deleted ({state})"),
            "The registration was not renewed or was cancelled. When the registry has deleted it, anyone can register it.",
            "Call your registrar today: in the redemption period the domain can still be bought back, afterwards it cannot.",
        ));
    } else if let Some(state) = ["client hold", "server hold"].into_iter().find(|s| is(s)) {
        v.push(f(
            "reg.hold",
            Severity::High,
            "reg.status",
            format!("{domain} is switched off ({state})"),
            "The registrar or the registry has taken the domain out of DNS, often because of a bill or an address that was not confirmed.",
            "Look for mail from your registrar, or ask them.",
        ));
    }
    if let Some([until]) = h.get("reg.expires")
        && let Some(t) = epoch(until)
        && leaving.is_none()
        && t - now < 30 * DAY
    {
        let (left, date) = (t - now, until.get(..10).unwrap_or(until));
        v.push(f(
            "reg.expiring",
            if left < 10 * DAY { Severity::High } else { Severity::Medium },
            "reg.expires",
            if left <= 0 {
                format!("The registration of {domain} ended on {date}")
            } else {
                format!("The registration of {domain} ends in {} ({date})", time_left(left))
            },
            "Without a renewal the website and mail stop, and later anyone can register the name.",
            "Renew it. If it renews by itself, check that the payment details at your registrar are still right.",
        ));
    }
    // Country registries have their own ways to lock a domain.
    let is_generic = domain.rsplit('.').next().is_some_and(|tld| tld.len() > 2 && !tld.contains(' '));
    if is_generic && !status.is_empty() && !status.iter().any(|s| s.contains("transfer prohibited") || s == "locked") {
        v.push(f(
            "reg.no-lock",
            Severity::Info,
            "reg.status",
            format!("{domain} is not locked against transfer"),
            "The lock stops the domain from being moved to another registrar without you taking it off first.",
            "Switch on the transfer lock at your registrar.",
        ));
    }
}

fn mta_sts(h: &Host, mx: &[String], null_mx: bool, v: &mut Vec<Finding>) {
    let policy = h.get("mail.MTA-STS policy").unwrap_or_default();
    if let Some(why) = policy.first().and_then(|p| p.strip_prefix("not usable: ")) {
        v.push(f(
            "mail.mta-sts-broken",
            Severity::Medium,
            "mail.MTA-STS policy",
            "The MTA-STS policy cannot be used",
            format!("The DNS record announces a policy, but {why}. New senders do without its protection, and those that remember an older policy keep to that one."),
            "Serve the policy at https://mta-sts.<domain>/.well-known/mta-sts.txt with a valid certificate and without a redirect, or remove the _mta-sts record.",
        ));
        return;
    }
    let rules = mail::StsPolicy {
        mode: policy.iter().find_map(|p| p.strip_prefix("mode: ")).unwrap_or("none").into(),
        mx: policy.iter().filter_map(|p| p.strip_prefix("mx: ")).map(str::to_string).collect(),
    };
    let left_out: Vec<&str> = mx.iter().filter_map(|m| m.split_whitespace().nth(1)).filter(|m| !null_mx && !rules.allows(m)).collect();
    if rules.mode != "none" && !left_out.is_empty() {
        let is_enforced = rules.mode == "enforce";
        v.push(f(
            "mail.mta-sts-mismatch",
            if is_enforced { Severity::High } else { Severity::Medium },
            "mail.MTA-STS policy",
            format!("The MTA-STS policy does not name {}", list(&left_out)),
            if is_enforced {
                "Gmail, Outlook and others refuse to deliver mail through a server that the policy leaves out."
            } else {
                "In testing mode mail still arrives. With mode: enforce it would not."
            },
            "Add the server as an mx: line to the policy, then change the id in the _mta-sts record.",
        ));
    }
}

/// Names for a title: at most five, then how many more.
fn list(names: &[&str]) -> String {
    let shown: Vec<&str> = names.iter().copied().take(5).collect();
    match names.len() - shown.len() {
        0 => shown.join(", "),
        more => format!("{} and {more} more", shown.join(", ")),
    }
}

/// What the page's response headers and cookies say. Each rule needs the header fact to have
/// been read: a page that could not be reached (could not check) is never judged.
fn header_findings(h: &Host, v: &mut Vec<Finding>) {
    let missing = |k: &str| h.get(k).is_some_and(<[String]>::is_empty);
    let value = |k: &str| h.get(k).and_then(|x| x.first()).map(String::as_str);

    if missing("web.CSP") {
        v.push(f(
            "web.no-csp",
            Severity::Low,
            "web.CSP",
            "No Content-Security-Policy header",
            "A policy tells the browser which sites may supply scripts to the page, which limits what injected script can do.",
            "Send a Content-Security-Policy, such as default-src 'self', and widen it only for what the page needs.",
        ));
    } else if let Some(csp) = value("web.CSP") {
        let weak = headers::csp_weaknesses(csp);
        if !weak.is_empty() {
            v.push(f(
                "web.csp-weak",
                Severity::Low,
                "web.CSP",
                "The Content-Security-Policy is weak",
                format!("Injected script can still run: {}.", weak.join("; ")),
                "Remove 'unsafe-inline' and 'unsafe-eval' (use nonces or hashes for the scripts you need) and name the sites scripts may come from.",
            ));
        }
    }
    if h.get("web.X-Frame-Options").is_some() && h.get("web.CSP").is_some() {
        // judged only when both facts were read, so a missing read is not "unprotected"
        if !headers::frame_protected(value("web.X-Frame-Options"), value("web.CSP")) {
            v.push(f(
                "web.no-frame-protection",
                Severity::Low,
                "web.X-Frame-Options",
                "The page can be shown inside someone else's frame",
                "Another site can frame this page invisibly and trick visitors into clicking on it (clickjacking).",
                "Send X-Frame-Options: DENY (or SAMEORIGIN), or frame-ancestors in the Content-Security-Policy.",
            ));
        }
    }
    if missing("web.X-Content-Type-Options") {
        v.push(f(
            "web.no-nosniff",
            Severity::Low,
            "web.X-Content-Type-Options",
            "No X-Content-Type-Options header",
            "Without nosniff a browser may treat an uploaded or mislabeled file as a script.",
            "Send X-Content-Type-Options: nosniff.",
        ));
    }
    if missing("web.Referrer-Policy") {
        v.push(f(
            "web.no-referrer-policy",
            Severity::Info,
            "web.Referrer-Policy",
            "No Referrer-Policy header",
            "Browsers decide for themselves how much of a page's address is sent to the sites it links to.",
            "Send Referrer-Policy: strict-origin-when-cross-origin (or stricter).",
        ));
    }
    let told: Vec<(&str, &str)> = [("web.Server", "Server"), ("web.X-Powered-By", "X-Powered-By")]
        .into_iter()
        .filter_map(|(k, n)| value(k).filter(|s| headers::names_a_version(s)).map(|s| (n, s)))
        .collect();
    if !told.is_empty() {
        let what: Vec<String> = told.iter().map(|(n, s)| format!("{n}: {s}")).collect();
        v.push(f(
            "web.version-disclosed",
            Severity::Info,
            "web.Server",
            "The server announces its software version",
            format!("{}. Anyone can look up the known flaws of exactly that version.", what.join(", ")),
            "Hide the version (server_tokens off in nginx, ServerTokens Prod in Apache, expose_php = Off in PHP) and keep the software updated.",
        ));
    }

    // Cookies: name and flags only.
    let cookies = h.get("web.cookies").unwrap_or_default();
    let without = |flag: &str| -> Vec<&str> {
        cookies
            .iter()
            .filter_map(|c| c.split_once(": "))
            .filter(|(_, flags)| !flags.split("; ").any(|x| x == flag))
            .map(|(name, _)| name)
            .collect()
    };
    let no_secure = without("Secure");
    if !no_secure.is_empty() {
        v.push(f(
            "web.cookie-no-secure",
            Severity::Medium,
            "web.cookies",
            format!("Cookies sent without Secure: {}", list(&no_secure)),
            "A cookie without Secure is also sent over plain HTTP, where anyone on the network can read it.",
            "Add the Secure flag to every cookie of an https site.",
        ));
    }
    let no_http_only = without("HttpOnly");
    if !no_http_only.is_empty() {
        v.push(f(
            "web.cookie-no-httponly",
            Severity::Low,
            "web.cookies",
            format!("Cookies readable by scripts (no HttpOnly): {}", list(&no_http_only)),
            "If one of these holds a session, script injected into the page can steal it. Cookies a page's own script must read are fine.",
            "Add HttpOnly to session and login cookies.",
        ));
    }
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
        check(h, NOW).into_iter().map(|f| (f.id, f.severity)).collect()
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
            ("dns.CNAME target", &["old-app.herokuapp.com: does not exist"]),
            ("dns.MX", &["10 mx.gone.org", "20 mx.x.org"]),
            ("dns.MX hosts", &["mx.gone.org: does not exist", "mx.x.org: exists"]),
            ("dns.SOA", &["primary a, contact b"]),
            ("dns.CAA", &[]),
            ("mail.DMARC", &["v=DMARC1; p=reject"]),
        ]);
        assert_eq!(ids(&h), [("dns.dangling-cname", Severity::High), ("dns.mx-missing", Severity::Medium), ("dns.no-caa", Severity::Info)]);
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
        assert_eq!(ids(&h), [("mail.spf-pass-all", Severity::High), ("mail.no-dmarc", Severity::Medium)]);
        let h = host(&[
            ("mail.SPF", &["v=spf1 include:a.org"]),
            ("mail.SPF lookups", &["12"]),
            ("mail.SPF problems", &["include:a.org has no SPF record (permerror)"]),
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
        let h = host(&[("mail.SPF", &["v=spf1 mx -all"]), ("mail.SPF lookups", &["11"]), ("mail.DMARC", &["v=DMARC1; p=reject"])]);
        assert_eq!(ids(&h), [("mail.spf-lookups", Severity::High)]);
        // redirect= decides instead of all
        let h = host(&[
            ("mail.SPF", &["v=spf1 redirect=_spf.x.org"]),
            ("mail.SPF lookups", &["10"]),
            ("mail.DMARC", &["v=DMARC1; p=quarantine"]),
        ]);
        assert_eq!(ids(&h), []);
        // two records of each
        let h = host(&[("mail.SPF", &["v=spf1 -all", "v=spf1 mx -all"]), ("mail.DMARC", &["v=DMARC1; p=none", "v=DMARC1; p=reject"])]);
        assert_eq!(ids(&h), [("mail.dmarc-many", Severity::High), ("mail.spf-many", Severity::High)]);
        // no mail at all: no DMARC finding; null MX also counts as no mail
        assert_eq!(ids(&host(&[("mail.DMARC", &[])])), []);
        assert_eq!(ids(&host(&[("dns.MX", &["0 ."]), ("mail.DMARC", &[])])), []);
        assert_eq!(ids(&host(&[("dns.MX", &["10 mx.x.org"]), ("mail.DMARC", &[])])), [("mail.no-dmarc", Severity::Medium)]);
        // a selector listed but without key
        let h = host(&[("mail.DKIM google", &[])]);
        assert_eq!(ids(&h), [("mail.dkim-missing", Severity::Medium)]);
        // a macro alone is not a permerror
        let h = host(&[("mail.SPF problems", &["include:%{i}.a.org uses a macro; not followed"])]);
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
        assert_eq!(ids(&until(13 * day + 1)), [("tls.expiring", Severity::High)]);
        assert_eq!(ids(&until(-1)), [("tls.expired", Severity::High)]);
        let h = host(&[("tls.trust", &["not trusted: the certificate expired"]), ("tls.valid until", &[&at(-day)])]);
        assert_eq!(ids(&h), [("tls.untrusted", Severity::High)]);
    }

    #[test]
    fn a_short_certificate_is_not_late() {
        let day = 86_400;
        let ids = |life: i64, left: i64| {
            let at = |s: i64| crate::collect::rfc3339(NOW + s);
            ids(&host(&[("tls.trust", &["trusted"]), ("tls.valid from", &[&at(left - life)]), ("tls.valid until", &[&at(left)])]))
        };
        // Renewed with a third left: 90, 45 and 6 days
        for (life, left) in [(90, 29), (45, 15), (6, 2), (365, 31)] {
            assert_eq!(ids(life * day, left * day), [], "{life}");
        }
        for (life, left, severity) in
            [(90, 26, Severity::Medium), (45, 13, Severity::Medium), (45, 6, Severity::High), (90, 13, Severity::High)]
        {
            assert_eq!(ids(life * day, left * day), [("tls.expiring", severity)], "{life} {left}");
        }
        assert_eq!((time_left(3 * 3600), time_left(3 * day), time_left(3700)), ("3 hours".into(), "3 days".into(), "1 hour".into()));
    }

    #[test]
    fn the_registration() {
        let at = |days: i64| crate::collect::rfc3339(NOW + days * 86_400);
        let reg =
            |status: &[&str], days: i64| ids(&host(&[("reg.domain", &["x.org"]), ("reg.status", status), ("reg.expires", &[&at(days)])]));
        let locked = &["client transfer prohibited"][..];
        assert_eq!(reg(locked, 31), []);
        assert_eq!(reg(locked, 29), [("reg.expiring", Severity::Medium)]);
        assert_eq!(reg(locked, 9), [("reg.expiring", Severity::High)]);
        assert_eq!(reg(locked, -1), [("reg.expiring", Severity::High)]);
        assert_eq!(reg(&["redemption period", "client transfer prohibited"], -40), [("reg.deleting", Severity::High)]);
        assert_eq!(reg(&["client hold", "client transfer prohibited"], 90), [("reg.hold", Severity::High)]);
        assert_eq!(reg(&["client delete prohibited"], 90), [("reg.no-lock", Severity::Info)]);
        assert_eq!(ids(&host(&[("reg.domain", &["the .de registry publishes no data"])])), []);
    }

    #[test]
    fn a_domain_anyone_can_register() {
        let h = host(&[
            ("dns.MX hosts", &["mx.gone.example: does not exist, gone.example is not registered"]),
            ("mail.SPF problems", &["include:_spf.gone.example does not exist, gone.example is not registered"]),
        ]);
        let found = check(&h, NOW);
        let titles: Vec<&str> = found.iter().map(|f| f.title.as_str()).collect();
        assert_eq!(
            titles,
            [
                "Mail server mx.gone.example does not exist, and anyone can register gone.example",
                "Anyone who registers gone.example may send mail as this domain"
            ]
        );
        assert!(found.iter().all(|f| f.severity == Severity::High));
    }

    /// A site over https with every header set and nothing wrong with its cookies.
    fn secure_site() -> Vec<(&'static str, &'static [&'static str])> {
        vec![
            ("web.http", &["http://x.org/ 301 -> https://x.org/ 200"]),
            ("web.https", &["https://x.org/ 200"]),
            ("web.HSTS", &["max-age=31536000"]),
            ("web.CSP", &["default-src 'self'"]),
            ("web.X-Frame-Options", &["DENY"]),
            ("web.X-Content-Type-Options", &["nosniff"]),
            ("web.Referrer-Policy", &["no-referrer"]),
            ("web.Permissions-Policy", &["camera=()"]),
            ("web.Server", &["nginx"]),
            ("web.X-Powered-By", &[]),
            ("web.cookies", &["sid: Secure; HttpOnly; SameSite=Lax"]),
        ]
    }

    fn with(changes: &[(&'static str, &'static [&'static str])]) -> Host {
        let mut facts = secure_site();
        for (k, v) in changes {
            facts.retain(|(key, _)| key != k);
            facts.push((k, v));
        }
        host(&facts)
    }

    #[test]
    fn a_site_with_every_header_is_clean() {
        assert_eq!(ids(&with(&[])), []);
    }

    #[test]
    fn missing_headers() {
        let h = with(&[("web.CSP", &[]), ("web.X-Frame-Options", &[]), ("web.X-Content-Type-Options", &[]), ("web.Referrer-Policy", &[])]);
        assert_eq!(
            ids(&h),
            [
                ("web.no-csp", Severity::Low),
                ("web.no-frame-protection", Severity::Low),
                ("web.no-nosniff", Severity::Low),
                ("web.no-referrer-policy", Severity::Info),
            ]
        );
        // frame-ancestors in the policy protects as well as X-Frame-Options
        let h = with(&[("web.CSP", &["default-src 'self'; frame-ancestors 'none'"]), ("web.X-Frame-Options", &[])]);
        assert_eq!(ids(&h), []);
    }

    #[test]
    fn a_weak_policy_and_a_version_that_is_announced() {
        let h = with(&[
            ("web.CSP", &["script-src 'self' 'unsafe-inline'; frame-ancestors 'self'"]),
            ("web.Server", &["nginx/1.18.0 (Ubuntu)"]),
            ("web.X-Powered-By", &["PHP/7.4.3"]),
        ]);
        assert_eq!(ids(&h), [("web.csp-weak", Severity::Low), ("web.version-disclosed", Severity::Info)]);
        let found = check(&h, 0);
        let v = found.iter().find(|f| f.id == "web.version-disclosed").unwrap();
        assert!(v.why.contains("Server: nginx/1.18.0 (Ubuntu)"), "{}", v.why);
        assert!(v.why.contains("X-Powered-By: PHP/7.4.3"), "{}", v.why);
    }

    #[test]
    fn cookies_without_flags() {
        let h = with(&[("web.cookies", &["sid: Secure; HttpOnly", "a: no flags", "b: HttpOnly", "c: Secure"])]);
        let found = check(&h, 0);
        let secure = found.iter().find(|f| f.id == "web.cookie-no-secure").unwrap();
        assert_eq!(secure.severity, Severity::Medium);
        assert_eq!(secure.title, "Cookies sent without Secure: a, b");
        let http = found.iter().find(|f| f.id == "web.cookie-no-httponly").unwrap();
        assert_eq!(http.title, "Cookies readable by scripts (no HttpOnly): a, c");
        // many names are cut
        let many: Vec<String> = (0..9).map(|i| format!("c{i}: no flags")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let mut h = with(&[]);
        h.set("web.cookies", Fact::values(many.iter().map(|s| s.to_string()).collect()));
        let found = check(&h, 0);
        let t = &found.iter().find(|f| f.id == "web.cookie-no-secure").unwrap().title;
        assert!(t.ends_with("and 4 more"), "{t}");
        // the findings never carry anything but names
        assert!(!format!("{found:?}").contains("value"));
    }

    #[test]
    fn a_page_that_was_not_reached_or_has_no_https_is_not_judged() {
        let mut h = with(&[]);
        for k in crate::headers::KEYS {
            h.set(k, Fact::Unchecked("the page answered 503".into()));
        }
        assert_eq!(ids(&h), []);
        // no HTTPS server at all
        let h = host(&[
            ("web.http", &["no HTTP (port 80 refused)"]),
            ("web.https", &["no HTTPS (port 443 refused)"]),
            ("web.HSTS", &[]),
            ("web.CSP", &[]),
            ("web.X-Frame-Options", &[]),
            ("web.X-Content-Type-Options", &[]),
            ("web.Referrer-Policy", &[]),
        ]);
        assert_eq!(ids(&h), []);
        // a read of the framing header alone does not decide about framing
        let h = with(&[]);
        let mut h2 = h.clone();
        h2.set("web.CSP", Fact::Unchecked("x".into()));
        assert!(!ids(&h2).iter().any(|(i, _)| *i == "web.no-frame-protection"));
    }

    #[test]
    fn web_problems() {
        let h = host(&[("web.http", &["http://x.org/ 200"]), ("web.https", &["https://x.org/ 200"]), ("web.HSTS", &[])]);
        assert_eq!(ids(&h), [("web.no-https-redirect", Severity::Medium), ("web.no-hsts", Severity::Low)]);
        // a redirect to an https site outside the names checked is fine
        let h = host(&[("web.http", &["http://x.org/ 301 -> https://shop.example/ (outside the names checked, not followed)"])]);
        assert_eq!(ids(&h), []);
        // redirect to https that then fails
        let h = host(&[("web.http", &["http://x.org/ 301 -> https://x.org/ 503"])]);
        assert_eq!(ids(&h), [("web.no-https-redirect", Severity::Medium)]);
        // no web server at all: nothing to judge
        let h = host(&[("web.http", &["no HTTP (port 80 refused)"]), ("web.https", &["no HTTPS (port 443 refused)"]), ("web.HSTS", &[])]);
        assert_eq!(ids(&h), []);
    }
}
