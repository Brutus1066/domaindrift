//! A check put together: what each name looks like now, what changed since the baseline, and
//! the problems found. Also how the baseline is updated.

use crate::checks::{self, Finding, Severity};
use crate::diff::{self, Change};
use crate::model::{Fact, Host, Snapshot};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct HostReport {
    pub name: String,
    /// No baseline for this name before this run.
    pub first: bool,
    pub changes: Vec<Change>,
    pub findings: Vec<Finding>,
    #[serde(skip)]
    unread_facts: usize,
    /// Changes and findings left out because of `ignore`.
    pub ignored: usize,
    pub facts: Host,
}

/// What not to report: `web.Server`, `web.no-csp`, `dns.*`, or one of these for one name only,
/// as in `www.example.com dns.A`.
#[derive(Debug, Clone, Default)]
pub struct Ignore(Vec<(Option<String>, String)>);

impl Ignore {
    pub fn parse(list: &[String]) -> Result<Ignore, String> {
        let one = |s: &String| {
            let s = s.trim();
            let (name, what) = match s.split_once(' ') {
                Some((name, what)) if name.contains('.') && !is_key(name) => (Some(crate::model::name_from(name)?), what.trim()),
                _ => (None, s),
            };
            if is_key(what) {
                Ok((name, what.to_string()))
            } else {
                Err(format!("`{s}` is not something to ignore: use names such as web.Server, web.no-csp or dns.*"))
            }
        };
        list.iter().map(one).collect::<Result<_, _>>().map(Ignore)
    }

    fn has(&self, name: &str, key: &str) -> bool {
        self.0.iter().any(|(n, what)| {
            n.as_deref().is_none_or(|n| n == name)
                && match what.strip_suffix('*') {
                    Some(start) => key.starts_with(start),
                    None => key.eq_ignore_ascii_case(what),
                }
        })
    }
}

fn is_key(s: &str) -> bool {
    ["dns.", "mail.", "tls.", "web.", "reg."].iter().any(|a| s.len() > a.len() && s.starts_with(a))
}

impl HostReport {
    pub fn unchecked(&self) -> usize {
        if self.first { self.unread_facts } else { self.changes.iter().filter(|c| matches!(c, Change::Unchecked { .. })).count() }
    }
    pub fn counted_changes(&self) -> usize {
        self.changes.iter().filter(|c| c.counts()).count()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub schema: u32,
    pub tool: String,
    pub version: String,
    pub checked_at: String,
    /// When the baseline compared with was last accepted.
    pub baseline_at: Option<String>,
    pub hosts: Vec<HostReport>,
}

impl Report {
    pub fn changes(&self) -> usize {
        self.hosts.iter().map(HostReport::counted_changes).sum()
    }
    pub fn unchecked(&self) -> usize {
        self.hosts.iter().map(HostReport::unchecked).sum()
    }
    pub fn findings(&self) -> impl Iterator<Item = &Finding> {
        self.hosts.iter().flat_map(|h| &h.findings)
    }
    pub fn count(&self, s: Severity) -> usize {
        self.findings().filter(|f| f.severity == s).count()
    }
    /// The Kindware exit codes. 1: findings at `fail_on` or worse; 3: otherwise something
    /// changed since the baseline; 2: otherwise something could not be checked; 0: nothing.
    pub fn exit_code(&self, fail_on: Option<Severity>) -> u8 {
        let bad = fail_on.is_some_and(|lvl| self.findings().any(|f| f.severity >= lvl));
        if bad {
            kindware_core::exit::FINDINGS
        } else if self.changes() > 0 {
            kindware_core::exit::CHANGED
        } else if self.unchecked() > 0 {
            kindware_core::exit::COULD_NOT_RUN
        } else {
            kindware_core::exit::CLEAN
        }
    }

    /// Every finding as a `kindware_core::Finding` about its name, for the suite's digest.
    pub fn core_findings(&self) -> Vec<kindware_core::Finding> {
        self.hosts.iter().flat_map(|h| h.findings.iter().map(|f| f.to_core(&h.name))).collect()
    }
}

/// Compares each name checked now with the baseline.
pub fn build(baseline: Option<&Snapshot>, now: &Snapshot, now_secs: i64, ignore: &Ignore) -> Report {
    let hosts = now
        .hosts
        .iter()
        .map(|h| {
            let old = baseline.and_then(|b| b.host(&h.name));
            let mut changes = old.map(|o| diff::compare(o, h)).unwrap_or_default();
            let mut findings = checks::check(h, now_secs);
            let all = changes.len() + findings.len();
            changes.retain(|c| !ignore.has(&h.name, c.key()));
            findings.retain(|f| !ignore.has(&h.name, f.id) && !ignore.has(&h.name, f.fact));
            HostReport {
                ignored: all - changes.len() - findings.len(),
                name: h.name.clone(),
                first: old.is_none(),
                unread_facts: h.facts.iter().filter(|(k, f)| matches!(f, Fact::Unchecked(_)) && !ignore.has(&h.name, k)).count(),
                changes,
                findings,
                facts: h.clone(),
            }
        })
        .collect();
    Report {
        schema: crate::model::SCHEMA,
        tool: "domaindrift".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        checked_at: now.collected_at.clone(),
        baseline_at: baseline.map(|b| b.collected_at.clone()),
        hosts,
    }
}

/// The baseline after a run. With `all`, every name checked is accepted as it is now; without,
/// names that had no baseline yet are added, and what the baseline did not know. Names not
/// checked are kept as they were.
pub fn updated_baseline(baseline: Option<&Snapshot>, now: &Snapshot, all: bool) -> Snapshot {
    let mut hosts: Vec<Host> = baseline.map(|b| b.hosts.clone()).unwrap_or_default();
    for h in &now.hosts {
        match hosts.iter_mut().find(|b| b.name == h.name) {
            Some(b) if all => *b = diff::accept(Some(b), h),
            Some(b) => diff::learn(b, h),
            None => hosts.push(diff::accept(None, h)),
        }
    }
    hosts.sort_by(|a, b| a.name.cmp(&b.name));
    let at =
        if all || baseline.is_none() { now.collected_at.clone() } else { baseline.map(|b| b.collected_at.clone()).unwrap_or_default() };
    Snapshot::new(at, hosts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(hosts: Vec<Host>) -> Snapshot {
        Snapshot::new("2026-12-13T00:00:00Z".into(), hosts)
    }
    fn host(name: &str, mx: &str) -> Host {
        let mut h = Host::new(name);
        h.set("dns.name", Fact::one("exists"));
        h.set("dns.MX", Fact::one(mx));
        h
    }

    #[test]
    fn first_run_then_change_then_accept() {
        let now = snap(vec![host("a.org", "10 mx.a.org")]);
        let r = build(None, &now, 0, &Ignore::default());
        assert!(r.hosts[0].first);
        assert_eq!(r.exit_code(Some(Severity::High)), 0);
        let base = updated_baseline(None, &now, false);
        assert_eq!(base.hosts.len(), 1);

        let later = snap(vec![host("a.org", "10 mx.evil.org"), host("b.org", "10 mx.b.org")]);
        let r = build(Some(&base), &later, 0, &Ignore::default());
        assert_eq!(r.changes(), 1);
        assert!(!r.hosts[0].first && r.hosts[1].first);
        assert_eq!(r.exit_code(None), 3);
        // a plain check adds the new name but does not accept the change
        let b2 = updated_baseline(Some(&base), &later, false);
        assert_eq!(b2.host("a.org").unwrap().get("dns.MX").unwrap(), ["10 mx.a.org"]);
        assert!(b2.host("b.org").is_some());
        // accept takes it
        let b3 = updated_baseline(Some(&b2), &later, true);
        assert_eq!(b3.host("a.org").unwrap().get("dns.MX").unwrap(), ["10 mx.evil.org"]);
        assert_eq!(build(Some(&b3), &later, 0, &Ignore::default()).changes(), 0);
    }

    #[test]
    fn what_is_ignored_is_counted() {
        let base = snap(vec![host("a.org", "10 mx.a.org"), host("b.org", "10 mx.b.org")]);
        let mut now = snap(vec![host("a.org", "10 x.a.org"), host("b.org", "10 x.b.org")]);
        now.hosts[0].set("mail.SPF", Fact::one("v=spf1 +all"));
        let ignore = |l: &[&str]| Ignore::parse(&l.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let r = build(Some(&base), &now, 0, &ignore(&["A.org dns.MX", "mail.*"]).unwrap());
        assert_eq!((r.hosts[0].ignored, r.changes()), (3, 1));
        assert!(r.hosts[0].findings.is_empty());
        for bad in ["server", "a.org", "dns.", "a.org server"] {
            assert!(ignore(&[bad]).is_err(), "{bad}");
        }
        assert!(ignore(&["mail.DKIM google", "dns.CNAME target"]).is_ok());
    }

    #[test]
    fn exit_codes() {
        let base = snap(vec![host("a.org", "10 mx.a.org")]);
        let mut h = host("a.org", "10 mx.a.org");
        h.set("tls.certificate", Fact::Unchecked("timed out".into()));
        // only "could not check": 2
        let r = build(Some(&base), &snap(vec![h.clone()]), 0, &Ignore::default());
        assert_eq!(r.changes(), 0);
        assert_eq!(r.exit_code(Some(Severity::High)), 2);
        // a finding at the level asked for: 1, even though something also changed
        h.set("mail.SPF", Fact::one("v=spf1 +all"));
        let r = build(Some(&base), &snap(vec![h.clone()]), 0, &Ignore::default());
        assert_eq!(r.exit_code(Some(Severity::High)), 1);
        // the same without asking for findings: the SPF record is new, a change: 3
        assert_eq!(r.exit_code(None), 3);
        // accepted: no change left, but one thing still could not be checked: 2
        let base2 = updated_baseline(Some(&base), &snap(vec![h.clone()]), true);
        let r = build(Some(&base2), &snap(vec![h]), 0, &Ignore::default());
        assert_eq!(r.changes(), 0);
        assert_eq!(r.exit_code(None), 2);
        assert_eq!(r.exit_code(Some(Severity::Medium)), 1);
    }

    #[test]
    fn findings_become_core_findings_about_their_name() {
        let base = snap(vec![host("a.org", "10 mx.a.org")]);
        let mut h = host("a.org", "10 mx.a.org");
        h.set("mail.SPF", Fact::one("v=spf1 +all"));
        let r = build(Some(&base), &snap(vec![h]), 0, &Ignore::default());
        let core = r.core_findings();
        let f = core.iter().find(|f| f.kind == "mail.spf-pass-all").unwrap();
        assert_eq!(f.subject, "a.org");
        assert_eq!(f.severity, Severity::High);
        assert!(f.detail.contains("End the record with -all"), "{}", f.detail);
        assert_eq!(f.json()["schema"], "kindware.finding/1");
    }
}
