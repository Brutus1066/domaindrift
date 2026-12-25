//! Turns what the network says about each name into facts. A failure is always "could not
//! check" with the reason, never "none": an unreachable server must not look like a clean one.

use crate::headers::{self, Page};
use crate::mail;
use crate::model::{Fact, Host};
use crate::net::{Ask, Dns, Miss, Net, Response, Rtype, not_public};
use crate::registry::{self, Registry};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;

/// How many names are checked at the same time.
pub const PARALLEL: usize = 8;
/// Redirects followed from one start address.
pub const MAX_REDIRECTS: usize = 10;
/// SPF records fetched while counting lookups (RFC 7208 allows 10 lookups; a few more are
/// read so that "more than 10" is certain).
const SPF_FETCHES: usize = 16;
/// Terms counted before giving up on a record that includes itself in many ways.
const SPF_TERMS: usize = 64;
/// Mail and name servers checked for existence.
const TARGETS: usize = 10;

#[derive(Debug, Clone)]
pub struct Options {
    /// Connect to private, loopback and link-local addresses too (your own internal names).
    pub allow_private: bool,
    /// DKIM selectors to read for every name, such as `google` or `selector1`.
    pub dkim: Vec<String>,
    /// Ask the domain registries until when the domains are registered.
    pub registry: bool,
    /// A folder for the list of domain registries.
    pub cache: Option<PathBuf>,
}

impl Default for Options {
    fn default() -> Options {
        Options { allow_private: false, dkim: Vec::new(), registry: true, cache: None }
    }
}

type BoxFut<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Runs futures at the same time and returns their results in order.
async fn all<T: Send + 'static>(futs: Vec<BoxFut<T>>) -> Vec<T> {
    let mut set = tokio::task::JoinSet::new();
    let n = futs.len();
    for (i, f) in futs.into_iter().enumerate() {
        set.spawn(async move { (i, f.await) });
    }
    let mut out: Vec<Option<T>> = (0..n).map(|_| None).collect();
    while let Some(r) = set.join_next().await {
        let (i, v) = r.expect("a check panicked");
        out[i] = Some(v);
    }
    out.into_iter().map(|v| v.expect("every task answers")).collect()
}

/// The domains redirects may be followed into: each name given, without a leading `www.`,
/// and everything under it.
pub fn scope(names: &[String]) -> Vec<String> {
    let mut v: Vec<String> = names.iter().map(|n| n.strip_prefix("www.").unwrap_or(n).to_string()).collect();
    v.sort();
    v.dedup();
    v
}

fn in_scope(host: &str, scope: &[String]) -> bool {
    scope.iter().any(|r| host == r || host.ends_with(&format!(".{r}")))
}

/// Checks every name, a few at a time, in the order given.
pub async fn collect<N: Net>(net: &N, names: &[String], opts: &Options) -> Vec<Host> {
    let scope = scope(names);
    let registry = Registry::new(net, opts);
    let mut hosts = Vec::new();
    for chunk in names.chunks(PARALLEL) {
        let futs: Vec<BoxFut<Host>> = chunk
            .iter()
            .map(|n| {
                let (net, n, opts, scope, registry) = (net.clone(), n.clone(), opts.clone(), scope.clone(), registry.clone());
                Box::pin(async move { host(&net, &n, &opts, &scope, &registry).await }) as BoxFut<Host>
            })
            .collect();
        hosts.extend(all(futs).await);
    }
    // A domain and the names under it have one registration: it is told once, at the domain.
    if opts.registry {
        for h in &mut hosts {
            let is_under_another = names.iter().any(|n| h.name.strip_suffix(n.as_str()).is_some_and(|r| r.ends_with('.')));
            if !is_under_another {
                let name = h.name.clone();
                registry::set_facts(&registry, h, &name).await;
            }
        }
    }
    hosts
}

fn dns_fact(d: &Dns) -> Fact {
    match d {
        Dns::Records(v) => Fact::values(v.clone()),
        Dns::NoData | Dns::NoName => Fact::none(),
        Dns::Failed(why) => Fact::Unchecked(format!("DNS: {why}")),
    }
}

const TYPES: [Rtype; 9] = [Rtype::A, Rtype::Aaaa, Rtype::Cname, Rtype::Mx, Rtype::Ns, Rtype::Txt, Rtype::Caa, Rtype::Ds, Rtype::Soa];

pub async fn host<N: Net>(net: &N, name: &str, opts: &Options, scope: &[String], registry: &Registry<N>) -> Host {
    let mut h = Host::new(name);
    let futs: Vec<BoxFut<Dns>> = TYPES
        .iter()
        .map(|&t| {
            let (net, name) = (net.clone(), name.to_string());
            Box::pin(async move { net.dns(&name, t).await }) as BoxFut<Dns>
        })
        .collect();
    let answers = all(futs).await;
    let get = |t: Rtype| &answers[TYPES.iter().position(|&x| x == t).unwrap()];

    let exists = answers.iter().any(|a| matches!(a, Dns::Records(_) | Dns::NoData));
    if !exists {
        let failed = answers.iter().find_map(|a| match a {
            Dns::Failed(why) => Some(why),
            _ => None,
        });
        let is_gone = answers.iter().any(|a| matches!(a, Dns::NoName));
        h.set(
            "dns.name",
            match failed {
                Some(why) if !is_gone => Fact::Unchecked(format!("DNS: {why}")),
                _ => Fact::one("does not exist"),
            },
        );
        return h;
    }
    h.set("dns.name", Fact::one("exists"));
    for &t in TYPES.iter().filter(|t| **t != Rtype::Txt) {
        h.set(&format!("dns.{}", t.label()), dns_fact(get(t)));
    }
    match get(Rtype::Txt) {
        Dns::Records(v) => {
            let (spf, other): (Vec<String>, Vec<String>) = v.iter().cloned().partition(|t| mail::is_spf(t));
            h.set("dns.TXT", Fact::values(other));
            h.set("mail.SPF", Fact::values(spf));
        }
        d => {
            h.set("dns.TXT", dns_fact(d));
            h.set("mail.SPF", dns_fact(d));
        }
    }

    // Whoever can create a name that these point to gets the visitors, the mail or the whole domain.
    for (t, key) in [(Rtype::Cname, "dns.CNAME target"), (Rtype::Mx, "dns.MX hosts"), (Rtype::Ns, "dns.NS hosts")] {
        if let Dns::Records(records) = get(t) {
            // `10 mx.example.com`; `0 .` says "no mail here" (RFC 7505)
            let targets = records.iter().filter_map(|r| r.split_whitespace().last()).filter(|t| *t != ".");
            h.set(key, targets_fact(registry, net, targets.take(TARGETS)).await);
        }
    }

    mail_facts(net, &mut h, name, opts, registry).await;

    // Addresses to connect to.
    let mut addrs: Vec<IpAddr> = Vec::new();
    let mut unknown = None;
    for t in [Rtype::A, Rtype::Aaaa] {
        match get(t) {
            Dns::Records(v) => addrs.extend(v.iter().filter_map(|a| a.parse::<IpAddr>().ok())),
            Dns::Failed(w) => unknown = Some(format!("DNS: {w}")),
            _ => {}
        }
    }
    let nothing = match (addrs.is_empty(), unknown) {
        (true, Some(why)) => Some(Fact::Unchecked(why)),
        (true, None) => Some(Fact::one("no address")),
        (false, _) => None,
    };
    let nothing = nothing.map_or_else(|| usable(&addrs, opts).map_err(Fact::Unchecked), Err);
    match nothing {
        Ok(targets) => web_facts(net, &mut h, name, &targets, opts, scope).await,
        Err(fact) => {
            for k in ["tls.certificate", "web.http", "web.https"] {
                h.set(k, fact.clone());
            }
        }
    }
    h
}

/// `name: exists`, `name: does not exist` or `name: does not exist, x.org is not registered`.
async fn targets_fact<N: Net>(registry: &Registry<N>, net: &N, targets: impl Iterator<Item = &str>) -> Fact {
    let mut v = Vec::new();
    for t in targets {
        match exists_name(net, t).await {
            Ok(true) => v.push(format!("{t}: exists")),
            Ok(false) => v.push(match registry.free(t).await {
                Some(domain) => format!("{t}: does not exist, {domain} is not registered"),
                None => format!("{t}: does not exist"),
            }),
            Err(e) => return Fact::Unchecked(e),
        }
    }
    Fact::values(v)
}

/// Whether a name exists (has any record), from its A answer; the resolver follows CNAMEs.
async fn exists_name<N: Net>(net: &N, name: &str) -> Result<bool, String> {
    match net.dns(name, Rtype::A).await {
        Dns::NoName => Ok(false),
        Dns::Records(_) | Dns::NoData => Ok(true),
        Dns::Failed(w) => Err(format!("DNS for {name}: {w}")),
    }
}

async fn txt_at<N: Net>(net: &N, name: &str, keep: impl Fn(&str) -> bool) -> Fact {
    match net.dns(name, Rtype::Txt).await {
        Dns::Records(v) => Fact::values(v.into_iter().filter(|t| keep(t)).collect()),
        d => dns_fact(&d),
    }
}

fn starts_ci(t: &str, p: &str) -> bool {
    t.trim_start().get(..p.len()).is_some_and(|s| s.eq_ignore_ascii_case(p))
}

/// A DKIM record with its key replaced by the key's length and SHA-256, to keep the baseline
/// short; an empty key means the selector was revoked.
pub fn dkim_summary(rec: &str) -> String {
    rec.split(';')
        .map(|p| {
            let p = p.trim();
            match p.split_once('=') {
                Some((k, v)) if k.trim().eq_ignore_ascii_case("p") => {
                    let key: String = v.chars().filter(|c| !c.is_whitespace()).collect();
                    if key.is_empty() {
                        "p= (revoked)".to_string()
                    } else {
                        let h = hex(&Sha256::digest(key.as_bytes()));
                        format!("p=<{} characters, sha256 {}>", key.len(), &h[..16])
                    }
                }
                _ => p.to_string(),
            }
        })
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("; ")
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

async fn mail_facts<N: Net>(net: &N, h: &mut Host, name: &str, opts: &Options, registry: &Registry<N>) {
    let dmarc = txt_at(net, &format!("_dmarc.{name}"), mail::is_dmarc).await;
    if dmarc == Fact::none() {
        h.set("mail.DMARC above", dmarc_above(net, name).await);
    }
    h.set("mail.DMARC", dmarc);
    let sts = txt_at(net, &format!("_mta-sts.{name}"), |t| starts_ci(t, "v=STSv1")).await;
    if sts.ok().is_some_and(|v| !v.is_empty()) {
        h.set("mail.MTA-STS policy", sts_policy(net, name, opts).await);
    }
    h.set("mail.MTA-STS", sts);
    h.set("mail.TLS-RPT", txt_at(net, &format!("_smtp._tls.{name}"), |t| starts_ci(t, "v=TLSRPTv1")).await);
    for sel in &opts.dkim {
        let f = match txt_at(net, &format!("{sel}._domainkey.{name}"), |t| starts_ci(t, "v=DKIM1") || t.contains("p=")).await {
            Fact::Values(v) => Fact::values(v.iter().map(|r| dkim_summary(r)).collect()),
            u => u,
        };
        h.set(&format!("mail.DKIM {sel}"), f);
    }
    // SPF lookups, counted the way receivers count them (RFC 7208 4.6.4).
    if let Some([spf]) = h.get("mail.SPF").map(<[String]>::to_vec).as_deref() {
        let (count, problems) = spf_lookups(net, name, spf, registry).await;
        h.set("mail.SPF lookups", count);
        h.set("mail.SPF problems", problems);
    }
}

/// The DMARC record that covers a name without one of its own, as `domain: record`
/// (the tree walk of RFC 9989 4.10).
async fn dmarc_above<N: Net>(net: &N, name: &str) -> Fact {
    let labels: Vec<&str> = name.split('.').collect();
    // From the parent, or from the last 7 labels of a longer name.
    let start = if labels.len() > 8 { labels.len() - 7 } else { 1 };
    let mut above = Vec::new();
    for i in start..labels.len() {
        let domain = labels[i..].join(".");
        match txt_at(net, &format!("_dmarc.{domain}"), mail::is_dmarc).await {
            Fact::Values(v) => {
                if let [one] = v.as_slice() {
                    let is_end = mail::parse_dmarc(one).tags.contains_key("psd");
                    above.push((domain, one.clone()));
                    if is_end {
                        break;
                    }
                }
            }
            unchecked => return unchecked,
        }
    }
    Fact::values(mail::covering(&above).map(|(d, r)| format!("{d}: {r}")).into_iter().collect())
}

/// The policy file that goes with an MTA-STS record (RFC 8461 3.3), or why senders cannot use it.
async fn sts_policy<N: Net>(net: &N, name: &str, opts: &Options) -> Fact {
    let host = format!("mta-sts.{name}");
    let unusable = |why: &str| Fact::one(format!("not usable: {why}"));
    let addrs = match addresses(net, &host, opts).await {
        Ok(a) => a,
        Err(why) if why.starts_with("DNS: ") => return Fact::Unchecked(format!("{host}: {why}")),
        Err(why) => return unusable(&format!("{host}: {why}")),
    };
    let ask = Ask { https: true, host: host.clone(), port: 443, path: "/.well-known/mta-sts.txt".into(), body: Some("text/plain") };
    match first_answer(&addrs, |a| net.get(ask.clone(), a)).await {
        Err(Miss::Refused(why)) => unusable(&why),
        Err(miss) => Fact::Unchecked(format!("{host}: {}", miss.why())),
        Ok(Response { trust: Err(why), .. }) => unusable(&format!("{host}: {why}")),
        Ok(r) if r.status >= 500 || r.status == 429 => Fact::Unchecked(format!("{host} answered {}", r.status)),
        Ok(r) if r.status != 200 => unusable(&format!("{host} answered {} instead of 200", r.status)),
        Ok(r) => match mail::parse_sts(&String::from_utf8_lossy(&r.body)) {
            Err(why) => unusable(&why),
            Ok(p) => Fact::values(std::iter::once(format!("mode: {}", p.mode)).chain(p.mx.iter().map(|m| format!("mx: {m}"))).collect()),
        },
    }
}

/// How many DNS lookups an SPF check needs, following include: and redirect=, and what is
/// wrong on the way.
pub async fn spf_lookups<N: Net>(net: &N, name: &str, record: &str, registry: &Registry<N>) -> (Fact, Fact) {
    let first = mail::parse_spf(record);
    let mut problems: Vec<String> = first.errors.iter().chain(&first.notes).map(|e| format!("{name}: {e}")).collect();
    let mut count = 0usize;
    // Each term with the domains that led to it: the same domain twice in a row of includes is
    // a loop, and twice side by side is only counted twice.
    let mut open: Vec<(String, Option<String>, Vec<String>)> =
        first.lookups.into_iter().rev().map(|(k, d)| (k, d, vec![name.to_string()])).collect();
    let mut fetched: HashMap<String, Vec<String>> = HashMap::new();
    while let Some((kind, domain, path)) = open.pop() {
        count += 1;
        if count > SPF_TERMS {
            break;
        }
        let Some(d) = domain else { continue };
        if d.contains('%') {
            problems.push(format!("{kind}:{d} uses a macro; not followed"));
            continue;
        }
        if path.contains(&d) {
            problems.push(format!("{kind}:{d} includes itself (permerror)"));
            continue;
        }
        if !fetched.contains_key(&d) {
            if fetched.len() >= SPF_FETCHES {
                continue;
            }
            let records = match net.dns(&d, Rtype::Txt).await {
                Dns::Records(v) => v.into_iter().filter(|t| mail::is_spf(t)).collect::<Vec<_>>(),
                Dns::NoData => Vec::new(),
                Dns::NoName => {
                    let free = registry.free(&d).await.map(|f| format!(", {f} is not registered")).unwrap_or_default();
                    problems.push(format!("{kind}:{d} does not exist{free}"));
                    fetched.insert(d, Vec::new());
                    continue;
                }
                Dns::Failed(w) => return (Fact::Unchecked(format!("DNS for {d}: {w}")), Fact::values(problems)),
            };
            match records.as_slice() {
                [] => problems.push(format!("{kind}:{d} has no SPF record (permerror)")),
                [one] => problems.extend(mail::parse_spf(one).errors.iter().map(|e| format!("{d}: {e}"))),
                _ => problems.push(format!("{d} has more than one SPF record (permerror)")),
            }
            fetched.insert(d.clone(), records);
        }
        if let [one] = fetched[&d].as_slice() {
            let path: Vec<String> = path.iter().cloned().chain([d.clone()]).collect();
            open.extend(mail::parse_spf(one).lookups.into_iter().rev().map(|(k, t)| (k, t, path.clone())));
        }
    }
    (Fact::one(count.to_string()), Fact::values(problems))
}

/// Tries each address once, and the first again when nothing but timeouts came back.
pub async fn first_answer<T, F: Future<Output = Result<T, Miss>>>(addrs: &[IpAddr], ask: impl Fn(IpAddr) -> F) -> Result<T, Miss> {
    let mut last = Miss::Failed("no address".into());
    for a in addrs {
        match ask(*a).await {
            Ok(r) => return Ok(r),
            Err(e) => last = e,
        }
    }
    match (&last, addrs.first()) {
        (Miss::TimedOut(_), Some(a)) => ask(*a).await,
        _ => Err(last),
    }
}

/// The addresses to connect to: the public ones, IPv4 first (many networks still cannot reach
/// IPv6), at most two.
fn usable(addrs: &[IpAddr], opts: &Options) -> Result<Vec<IpAddr>, String> {
    let mut ok: Vec<IpAddr> = addrs.iter().copied().filter(|a| opts.allow_private || not_public(*a).is_none()).collect();
    if let (true, Some(a)) = (ok.is_empty(), addrs.first()) {
        let what = not_public(*a).unwrap_or("not public");
        return Err(format!("{a} is {what}: not connected to (use --allow-private for your own internal names)"));
    }
    ok.sort_by_key(|a| (a.is_ipv6(), *a));
    ok.truncate(2);
    Ok(ok)
}

async fn web_facts<N: Net>(net: &N, h: &mut Host, name: &str, targets: &[IpAddr], opts: &Options, scope: &[String]) {
    // The certificate.
    match first_answer(targets, |a| net.cert(name, a)).await {
        Ok(c) => {
            h.set("tls.certificate", Fact::one(c.fingerprint));
            h.set("tls.subject", Fact::one(c.subject));
            h.set("tls.issuer", Fact::one(c.issuer));
            h.set("tls.names", Fact::values(c.names));
            h.set("tls.key", Fact::one(c.key));
            h.set("tls.valid from", Fact::one(rfc3339(c.not_before)));
            h.set("tls.valid until", Fact::one(rfc3339(c.not_after)));
            h.set(
                "tls.trust",
                Fact::one(match c.trust {
                    Ok(()) => "trusted".to_string(),
                    Err(e) => format!("not trusted: {e}"),
                }),
            );
            h.set("tls.protocol", Fact::one(c.protocol));
        }
        Err(Miss::Refused(_)) => h.set("tls.certificate", Fact::one("no HTTPS (port 443 refused)")),
        Err(miss) => h.set("tls.certificate", Fact::Unchecked(miss.why().into())),
    }

    // Where http:// and https:// lead.
    for https in [false, true] {
        let key = if https { "web.https" } else { "web.http" };
        let Followed { chain, hsts, page } = follow(net, name, https, targets, opts, scope).await;
        if https {
            headers::set_facts(h, &page);
            let f = match (hsts, &chain) {
                (Some(Some(v)), _) => Fact::one(v),
                (Some(None), _) => Fact::none(),
                // No HTTPS server at all: no header, and nothing unknown.
                (None, Fact::Values(_)) => Fact::none(),
                (None, Fact::Unchecked(w)) => Fact::Unchecked(w.clone()),
            };
            h.set("web.HSTS", f);
        }
        h.set(key, chain);
    }
}

pub fn rfc3339(t: i64) -> String {
    jiff::Timestamp::from_second(t).map(|t| t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()).unwrap_or_else(|_| t.to_string())
}

/// A URL as followed: scheme, host, port, path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Url {
    pub fn show(&self) -> String {
        let scheme = if self.https { "https" } else { "http" };
        let default = if self.https { 443 } else { 80 };
        if self.port == default {
            format!("{scheme}://{}{}", self.host, self.path)
        } else {
            format!("{scheme}://{}:{}{}", self.host, self.port, self.path)
        }
    }
}

/// An https:// or http:// address.
pub fn parse_url(address: &str) -> Option<Url> {
    let start = Url { https: true, host: String::new(), port: 443, path: "/".into() };
    resolve(&start, address).filter(|u| !u.host.is_empty())
}

/// Resolves a Location header against the URL it came from. Only http and https.
pub fn resolve(base: &Url, loc: &str) -> Option<Url> {
    let loc = loc.trim();
    let abs = |https: bool, rest: &str| -> Option<Url> {
        let (auth, path) = match rest.find(['/', '?', '#']) {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let auth = auth.rsplit('@').next()?; // drop user info
        // An address in brackets ([::1]) fails the name check below: not followed.
        let (host, port) = match auth.rsplit_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().ok()?),
            None => (auth, if https { 443 } else { 80 }),
        };
        let host = crate::model::normalize_name(host).ok()?;
        let path = path.split('#').next().unwrap_or("/");
        let path = if path.starts_with('/') { path.to_string() } else { format!("/{path}") };
        Some(Url { https, host, port, path })
    };
    let lower = loc.to_ascii_lowercase();
    if lower.starts_with("https://") {
        abs(true, &loc[8..])
    } else if lower.starts_with("http://") {
        abs(false, &loc[7..])
    } else if let Some(rest) = loc.strip_prefix("//") {
        abs(base.https, rest)
    } else if loc.contains("://") || lower.starts_with("javascript:") || lower.starts_with("data:") {
        None
    } else {
        let path = if loc.starts_with('/') {
            loc.to_string()
        } else {
            let dir = &base.path[..base.path.rfind('/').map_or(0, |i| i + 1)];
            format!("{}{loc}", if dir.is_empty() { "/" } else { dir })
        };
        Some(Url { path: path.split('#').next().unwrap_or("/").to_string(), ..base.clone() })
    }
}

/// What following redirects from one start address found.
struct Followed {
    /// The chain as one value.
    chain: Fact,
    /// For https, the first response's HSTS header (outer None: no HTTPS answer at all).
    hsts: Option<Option<String>>,
    /// The headers of the page the chain ended on.
    page: Page,
}

/// Follows redirects from `http(s)://name/`.
async fn follow<N: Net>(net: &N, name: &str, https: bool, first: &[IpAddr], opts: &Options, scope: &[String]) -> Followed {
    let mut url = Url { https, host: name.to_string(), port: if https { 443 } else { 80 }, path: "/".into() };
    let mut steps: Vec<String> = Vec::new();
    let mut hsts = None;
    let mut page = Page::Unknown("the page was not reached over https".into());
    let mut visited = BTreeSet::new();
    for hop in 0..=MAX_REDIRECTS {
        if !visited.insert(url.show()) {
            steps.push(format!("{} (loops)", url.show()));
            break;
        }
        let addrs: Vec<IpAddr> = if hop == 0 {
            first.to_vec()
        } else {
            match addresses(net, &url.host, opts).await {
                Ok(a) => a,
                // DNS gave no answer: where this leads is not known now
                Err(e) if e.starts_with("DNS: ") => {
                    return unknown(&url, &e, hsts);
                }
                Err(e) => {
                    steps.push(format!("{} ({e})", url.show()));
                    break;
                }
            }
        };
        let ask = Ask { https: url.https, host: url.host.clone(), port: url.port, path: url.path.clone(), body: None };
        let r = match first_answer(&addrs, |a| net.get(ask.clone(), a)).await {
            Ok(r) => r,
            Err(Miss::Refused(_)) if hop == 0 => {
                let what = if https { "no HTTPS" } else { "no HTTP" };
                return Followed { chain: Fact::one(format!("{what} (port {} refused)", url.port)), hsts: None, page: Page::NoHttps };
            }
            Err(Miss::Refused(why)) => {
                steps.push(format!("{} ({why})", url.show()));
                break;
            }
            Err(miss) if hop == 0 => {
                let why = miss.why().to_string();
                return Followed { page: Page::Unknown(why.clone()), chain: Fact::Unchecked(why), hsts: None };
            }
            Err(miss) => return unknown(&url, miss.why(), hsts),
        };
        if hop == 0 && https {
            hsts = Some(r.hsts.clone());
        }
        steps.push(format!("{} {}", url.show(), r.status));
        if !(300..400).contains(&r.status) {
            page = if !url.https {
                // the rule about redirects says so
                Page::NotHere
            } else if (400..500).contains(&r.status) && !matches!(r.status, 408 | 429) {
                Page::NotHere
            } else if r.status >= 400 {
                Page::Unknown(format!("the page answered {}", r.status))
            } else {
                Page::Seen(r.security.clone())
            };
            break;
        }
        let Some(next) = r.location.as_deref().and_then(|l| resolve(&url, l)) else {
            steps.push(format!(
                "(Location {} not followed)",
                r.location.as_deref().and_then(|l| l.split_whitespace().next()).unwrap_or("missing")
            ));
            break;
        };
        if !in_scope(&next.host, scope) {
            steps.push(format!("{} (outside the names checked, not followed)", next.show()));
            page = Page::NotHere;
            break;
        }
        if hop == MAX_REDIRECTS {
            steps.push(format!("{} (more than {MAX_REDIRECTS} redirects)", next.show()));
            break;
        }
        url = next;
    }
    Followed { chain: Fact::one(steps.join(" -> ")), hsts, page }
}

/// A failure on the way is not a fact about the site: it would look like a change now and
/// like another one when it works again.
fn unknown(at: &Url, why: &str, hsts: Option<Option<String>>) -> Followed {
    let at = crate::model::steady("web.https", &at.show());
    let why = format!("{at}: {why}");
    Followed { chain: Fact::Unchecked(why.clone()), hsts, page: Page::Unknown(why) }
}

/// The addresses of a host to connect to. An error that starts with `DNS: ` is a failure;
/// any other one is a lasting state.
pub async fn addresses<N: Net>(net: &N, host: &str, opts: &Options) -> Result<Vec<IpAddr>, String> {
    let mut v = Vec::new();
    for t in [Rtype::A, Rtype::Aaaa] {
        match net.dns(host, t).await {
            Dns::Records(r) => v.extend(r.iter().filter_map(|a| a.parse::<IpAddr>().ok())),
            Dns::Failed(w) => return Err(format!("DNS: {w}")),
            _ => {}
        }
    }
    if v.is_empty() {
        return Err("no address".into());
    }
    usable(&v, opts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{Cert, Cookie, Security};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    /// Made-up answers. A name with no entry for a type: NoData if it has any entry, else
    /// NoName. Connections not listed are refused.
    #[derive(Clone, Default)]
    struct Fake {
        dns: Arc<HashMap<(String, Rtype), Dns>>,
        certs: Arc<HashMap<String, Result<Cert, Miss>>>,
        http: Arc<HashMap<String, Result<Response, Miss>>>,
        asked: Arc<Mutex<Vec<String>>>,
    }

    impl Fake {
        fn new(dns: &[(&str, Rtype, Dns)], certs: &[(&str, Result<Cert, Miss>)], http: &[(&str, Result<Response, Miss>)]) -> Fake {
            Fake {
                dns: Arc::new(dns.iter().map(|(n, t, d)| ((n.to_string(), *t), d.clone())).collect()),
                certs: Arc::new(certs.iter().map(|(n, c)| (n.to_string(), c.clone())).collect()),
                http: Arc::new(http.iter().map(|(u, r)| (u.to_string(), r.clone())).collect()),
                asked: Arc::default(),
            }
        }
        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }
    }

    impl Net for Fake {
        async fn dns(&self, name: &str, t: Rtype) -> Dns {
            if let Some(d) = self.dns.get(&(name.to_string(), t)) {
                return d.clone();
            }
            if self.dns.keys().any(|(n, _)| n == name) { Dns::NoData } else { Dns::NoName }
        }
        async fn cert(&self, host: &str, addr: IpAddr) -> Result<Cert, Miss> {
            self.asked.lock().unwrap().push(format!("cert {host} {addr}"));
            self.certs.get(host).cloned().unwrap_or_else(|| Err(refused(addr, 443)))
        }
        async fn get(&self, ask: Ask, addr: IpAddr) -> Result<Response, Miss> {
            let port = ask.port;
            let u = Url { https: ask.https, host: ask.host, port, path: ask.path }.show();
            self.asked.lock().unwrap().push(format!("get {u} {addr}"));
            self.http.get(&u).cloned().unwrap_or_else(|| Err(refused(addr, port)))
        }
    }

    fn refused(addr: IpAddr, port: u16) -> Miss {
        Miss::Refused(format!("connection refused by {addr} port {port}"))
    }
    fn late(why: &str) -> Miss {
        Miss::TimedOut(why.into())
    }
    fn file(status: u16, body: &str) -> Result<Response, Miss> {
        ok(status, None, None).map(|r| Response { body: body.into(), ..r })
    }
    /// Asks no domain registry.
    fn offline(net: &Fake) -> Registry<Fake> {
        Registry::new(net, &Options { registry: false, ..Options::default() })
    }

    fn rec(v: &[&str]) -> Dns {
        Dns::Records(v.iter().map(|s| s.to_string()).collect())
    }
    fn ok(status: u16, location: Option<&str>, hsts: Option<&str>) -> Result<Response, Miss> {
        Ok(Response {
            status,
            location: location.map(Into::into),
            hsts: hsts.map(Into::into),
            security: Security::default(),
            trust: Ok(()),
            body: Vec::new(),
        })
    }
    fn cert() -> Cert {
        Cert {
            fingerprint: "ab".into(),
            subject: "CN=x.org".into(),
            issuer: "C=US, O=Let's Encrypt, CN=R11".into(),
            names: vec!["x.org".into()],
            key: "EC 256 sha256:1".into(),
            not_before: 1_790_000_000,
            not_after: 1_800_000_000,
            trust: Ok(()),
            protocol: "TLS 1.3".into(),
        }
    }
    async fn one(net: &Fake, name: &str, opts: &Options, names: &[&str]) -> Host {
        let names: Vec<String> = names.iter().map(|s| s.to_string()).collect();
        host(net, name, opts, &scope(&names), &offline(net)).await
    }
    fn get<'a>(h: &'a Host, k: &str) -> &'a Fact {
        h.facts.get(k).unwrap_or_else(|| panic!("{k} missing: {:#?}", h.facts))
    }
    fn vals(v: &[&str]) -> Fact {
        Fact::values(v.iter().map(|s| s.to_string()).collect())
    }

    #[tokio::test]
    async fn a_whole_site() {
        let net = Fake::new(
            &[
                ("x.org", Rtype::A, rec(&["93.184.215.14"])),
                ("x.org", Rtype::Mx, rec(&["10 mx.x.org"])),
                ("x.org", Rtype::Txt, rec(&["v=spf1 mx -all", "google-site-verification=1"])),
                ("x.org", Rtype::Soa, rec(&["primary ns1.x.org, contact h.x.org"])),
                ("mx.x.org", Rtype::A, rec(&["93.184.215.15"])),
                ("_dmarc.x.org", Rtype::Txt, rec(&["v=DMARC1; p=reject", "unrelated"])),
                ("www.x.org", Rtype::A, rec(&["93.184.215.14"])),
            ],
            &[("x.org", Ok(cert()))],
            &[
                ("http://x.org/", ok(301, Some("https://x.org/"), None)),
                ("https://x.org/", ok(301, Some("https://www.x.org/"), Some("max-age=63072000"))),
                (
                    "https://www.x.org/",
                    page(
                        200,
                        None,
                        Security {
                            csp: Some("default-src 'self'".into()),
                            frame_options: Some("DENY".into()),
                            content_type_options: Some("nosniff".into()),
                            referrer_policy: Some("no-referrer".into()),
                            ..Security::default()
                        },
                    ),
                ),
            ],
        );
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        assert_eq!(get(&h, "dns.name"), &vals(&["exists"]));
        assert_eq!(get(&h, "dns.TXT"), &vals(&["google-site-verification=1"]));
        assert_eq!(get(&h, "mail.SPF"), &vals(&["v=spf1 mx -all"]));
        assert_eq!(get(&h, "mail.SPF lookups"), &vals(&["1"]));
        assert_eq!(get(&h, "mail.DMARC"), &vals(&["v=DMARC1; p=reject"]));
        assert_eq!(get(&h, "dns.MX hosts"), &vals(&["mx.x.org: exists"]));
        assert_eq!(get(&h, "tls.trust"), &vals(&["trusted"]));
        assert_eq!(get(&h, "tls.valid until"), &vals(&["2027-01-15T08:00:00Z"]));
        assert_eq!(get(&h, "web.http"), &vals(&["http://x.org/ 301 -> https://x.org/ 301 -> https://www.x.org/ 200"]));
        assert_eq!(get(&h, "web.HSTS"), &vals(&["max-age=63072000"]));
        assert!(crate::checks::check(&h, 1_797_000_000).iter().all(|f| f.severity == crate::checks::Severity::Info));
    }

    #[tokio::test]
    async fn dangling_cname_and_missing_mx_host() {
        let net = Fake::new(
            &[
                ("shop.x.org", Rtype::Cname, rec(&["gone.cloudhost.example"])),
                ("shop.x.org", Rtype::A, Dns::NoName),
                ("shop.x.org", Rtype::Mx, rec(&["10 mx.expired.example", "20 ."])),
            ],
            &[],
            &[],
        );
        let h = one(&net, "shop.x.org", &Options::default(), &["shop.x.org"]).await;
        assert_eq!(get(&h, "dns.name"), &vals(&["exists"]));
        assert_eq!(get(&h, "dns.CNAME target"), &vals(&["gone.cloudhost.example: does not exist"]));
        assert_eq!(get(&h, "dns.MX hosts"), &vals(&["mx.expired.example: does not exist"]));
        assert_eq!(get(&h, "tls.certificate"), &vals(&["no address"]));
        assert_eq!(get(&h, "web.http"), &vals(&["no address"]));
        assert!(net.asked().is_empty(), "nothing to connect to");
    }

    #[tokio::test]
    async fn failures_are_never_none() {
        // Every query fails: the name is unknown, and nothing else is claimed.
        let fail = Dns::Failed("timed out".into());
        let all: Vec<(&str, Rtype, Dns)> = TYPES.iter().map(|&t| ("x.org", t, fail.clone())).collect();
        let h = one(&Fake::new(&all, &[], &[]), "x.org", &Options::default(), &["x.org"]).await;
        assert_eq!(h.facts.len(), 1);
        assert!(matches!(get(&h, "dns.name"), Fact::Unchecked(w) if w.contains("timed out")));
        // Only the address query fails: TLS and web are unknown, not "no address".
        let net = Fake::new(
            &[
                ("x.org", Rtype::A, fail.clone()),
                ("x.org", Rtype::Txt, fail.clone()),
                ("x.org", Rtype::Soa, rec(&["primary a, contact b"])),
            ],
            &[],
            &[],
        );
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        assert!(matches!(get(&h, "dns.A"), Fact::Unchecked(_)));
        assert!(matches!(get(&h, "mail.SPF"), Fact::Unchecked(_)));
        assert!(matches!(get(&h, "tls.certificate"), Fact::Unchecked(_)));
        assert!(matches!(get(&h, "web.https"), Fact::Unchecked(_)));
        // A connection that times out is unknown; one that is refused is a fact.
        let net = Fake::new(
            &[("x.org", Rtype::A, rec(&["93.184.215.14"]))],
            &[("x.org", Err(late("connecting to 93.184.215.14 port 443 timed out")))],
            &[("http://x.org/", Err(late("connecting to 93.184.215.14 port 80 timed out")))],
        );
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        assert!(matches!(get(&h, "tls.certificate"), Fact::Unchecked(w) if w.contains("timed out")));
        assert!(matches!(get(&h, "web.http"), Fact::Unchecked(_)));
        assert_eq!(get(&h, "web.https"), &vals(&["no HTTPS (port 443 refused)"]));
        assert_eq!(get(&h, "web.HSTS"), &Fact::none());
    }

    /// Fails the first time it is asked, then answers.
    #[derive(Clone, Default)]
    struct Flaky(Arc<Mutex<u32>>, Fake);
    impl Net for Flaky {
        async fn dns(&self, name: &str, t: Rtype) -> Dns {
            self.1.dns(name, t).await
        }
        async fn cert(&self, host: &str, addr: IpAddr) -> Result<Cert, Miss> {
            let n = {
                let mut n = self.0.lock().unwrap();
                *n += 1;
                *n
            };
            if n == 1 { Err(late("TLS handshake with x timed out")) } else { self.1.cert(host, addr).await }
        }
        async fn get(&self, ask: Ask, addr: IpAddr) -> Result<Response, Miss> {
            self.1.get(ask, addr).await
        }
    }

    #[tokio::test]
    async fn one_retry_after_a_timeout_only() {
        let fake = Fake::new(&[("x.org", Rtype::A, rec(&["93.184.215.14"]))], &[("x.org", Ok(cert()))], &[]);
        let h = one_with(&Flaky(Arc::default(), fake.clone()), "x.org").await;
        assert_eq!(get(&h, "tls.certificate"), &vals(&["ab"]));
        // refused is not retried
        let fake = Fake::new(&[("x.org", Rtype::A, rec(&["93.184.215.14"]))], &[], &[]);
        let h = one(&fake, "x.org", &Options::default(), &["x.org"]).await;
        let gets = fake.asked().iter().filter(|a| a.starts_with("get http://")).count();
        assert_eq!(gets, 1, "{:?}", fake.asked());
        assert_eq!(get(&h, "web.http"), &vals(&["no HTTP (port 80 refused)"]));
    }

    async fn one_with<N: Net>(net: &N, name: &str) -> Host {
        host(net, name, &Options::default(), &scope(&[name.to_string()]), &Registry::new(net, &Options::default())).await
    }

    #[tokio::test]
    async fn private_addresses_are_not_connected_to() {
        let net = Fake::new(&[("intranet.x.org", Rtype::A, rec(&["10.0.0.5"]))], &[("intranet.x.org", Ok(cert()))], &[]);
        let h = one(&net, "intranet.x.org", &Options::default(), &["intranet.x.org"]).await;
        assert!(matches!(get(&h, "tls.certificate"), Fact::Unchecked(w) if w.contains("--allow-private")));
        assert!(net.asked().is_empty(), "{:?}", net.asked());
        let opts = Options { allow_private: true, ..Options::default() };
        let h = one(&net, "intranet.x.org", &opts, &["intranet.x.org"]).await;
        assert_eq!(get(&h, "tls.certificate"), &vals(&["ab"]));
        // a public name may not redirect into a private address either
        let net = Fake::new(
            &[("x.org", Rtype::A, rec(&["93.184.215.14"])), ("admin.x.org", Rtype::A, rec(&["169.254.169.254"]))],
            &[],
            &[("http://x.org/", ok(302, Some("http://admin.x.org/latest/meta-data/"), None))],
        );
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        let Fact::Values(v) = get(&h, "web.http") else { panic!() };
        assert!(
            v[0].ends_with(
                "(169.254.169.254 is link-local (cloud metadata lives here): not connected to (use --allow-private for your own internal names))"
            ),
            "{v:?}"
        );
        assert!(!net.asked().iter().any(|a| a.contains("169.254")));
    }

    fn page(status: u16, location: Option<&str>, security: Security) -> Result<Response, Miss> {
        Ok(Response { status, location: location.map(Into::into), hsts: None, security, trust: Ok(()), body: Vec::new() })
    }

    fn header_net(https: &[(&str, Result<Response, Miss>)]) -> Fake {
        Fake::new(&[("x.org", Rtype::A, rec(&["93.184.215.14"]))], &[], https)
    }

    #[tokio::test]
    async fn headers_come_from_the_page_the_https_chain_ends_on() {
        let redirector = Security { server: Some("redirector".into()), ..Security::default() };
        let site = Security {
            csp: Some("default-src 'self'".into()),
            frame_options: Some("DENY".into()),
            server: Some("nginx".into()),
            cookies: vec![Cookie { name: "sid".into(), secure: true, http_only: true, same_site: Some("Lax".into()) }],
            ..Security::default()
        };
        // the plain-http answer carries a header too: it must not be read as the page's
        let plain = Security { powered_by: Some("PHP/7.4.3".into()), ..Security::default() };
        let net = header_net(&[
            ("http://x.org/", page(200, None, plain)),
            ("https://x.org/", page(301, Some("/home"), redirector)),
            ("https://x.org/home", page(200, None, site)),
        ]);
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        assert_eq!(get(&h, "web.CSP"), &vals(&["default-src 'self'"]));
        assert_eq!(get(&h, "web.X-Frame-Options"), &vals(&["DENY"]));
        assert_eq!(get(&h, "web.Server"), &vals(&["nginx"]));
        assert_eq!(get(&h, "web.X-Powered-By"), &Fact::none());
        assert_eq!(get(&h, "web.X-Content-Type-Options"), &Fact::none());
        assert_eq!(get(&h, "web.cookies"), &vals(&["sid: Secure; HttpOnly; SameSite=Lax"]));
    }

    #[tokio::test]
    async fn a_page_that_was_not_reached_is_never_a_missing_header() {
        // the final page is an error page
        let net = header_net(&[("http://x.org/", ok(200, None, None)), ("https://x.org/", ok(503, None, None))]);
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        for k in headers::KEYS {
            assert_eq!(get(&h, k), &Fact::Unchecked("the page answered 503".into()), "{k}");
        }
        // a step on the way that failed is unknown, not a new place it leads to
        let net = header_net(&[
            ("http://x.org/", ok(200, None, None)),
            ("https://x.org/", ok(301, Some("/a?t=secret"), None)),
            ("https://x.org/a?t=secret", Err(late("no answer within 10 s"))),
        ]);
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        let why = Fact::Unchecked("https://x.org/a?...: no answer within 10 s".into());
        assert_eq!(get(&h, "web.https"), &why);
        assert_eq!(get(&h, "web.CSP"), &why);
        // a chain that leaves the names checked, and a name without a page, are lasting states:
        // nothing to judge, and nothing that could not be checked
        for status in [401, 403, 404] {
            let net = header_net(&[("http://x.org/", ok(200, None, None)), ("https://x.org/", ok(status, None, None))]);
            let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
            assert!(!h.facts.values().any(|f| matches!(f, Fact::Unchecked(_))));
            assert!(!h.facts.contains_key("web.CSP"));
        }
        let net = header_net(&[("http://x.org/", ok(200, None, None)), ("https://x.org/", ok(301, Some("https://other.example/"), None))]);
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        assert!(!h.facts.contains_key("web.CSP") && !h.facts.contains_key("web.cookies"));
        assert!(!h.facts.values().any(|f| matches!(f, Fact::Unchecked(_))));
        // a chain that loops
        let net = header_net(&[("http://x.org/", ok(200, None, None)), ("https://x.org/", ok(302, Some("/"), None))]);
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        assert!(matches!(get(&h, "web.CSP"), Fact::Unchecked(_)));
        // a redirect from https to plain http is not a page to judge
        let net = header_net(&[("http://x.org/", ok(200, None, None)), ("https://x.org/", ok(302, Some("http://x.org/"), None))]);
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        assert!(!h.facts.contains_key("web.CSP"));
    }

    #[tokio::test]
    async fn no_https_server_means_no_headers_and_nothing_unknown() {
        // port 443 refused: not a failure, nothing to find
        let net = header_net(&[("http://x.org/", ok(200, None, None))]);
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        for k in headers::KEYS {
            assert_eq!(get(&h, k), &Fact::none(), "{k}");
        }
        // port 443 answers with something else: could not check
        let net = header_net(&[("http://x.org/", ok(200, None, None)), ("https://x.org/", Err(late("no answer within 10 s")))]);
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        assert!(matches!(get(&h, "web.CSP"), Fact::Unchecked(_)));
    }

    #[tokio::test]
    async fn redirects_stay_in_scope_and_stop() {
        let net = Fake::new(
            &[("x.org", Rtype::A, rec(&["93.184.215.14"]))],
            &[],
            &[
                ("http://x.org/", ok(301, Some("https://evil.example/phish"), None)),
                ("https://x.org/", ok(302, Some("/a"), None)),
                ("https://x.org/a", ok(302, Some("//x.org/"), None)),
            ],
        );
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        assert_eq!(
            get(&h, "web.http"),
            &vals(&["http://x.org/ 301 -> https://evil.example/phish (outside the names checked, not followed)"])
        );
        assert_eq!(get(&h, "web.https"), &vals(&["https://x.org/ 302 -> https://x.org/a 302 -> https://x.org/ (loops)"]));
        assert!(!net.asked().iter().any(|a| a.contains("evil")));
    }

    #[tokio::test]
    async fn spf_lookups_through_includes() {
        let net = Fake::new(
            &[
                ("a.x.org", Rtype::Txt, rec(&["v=spf1 include:c.x.org a a -all"])),
                ("b.x.org", Rtype::Txt, rec(&["not spf"])),
                ("c.x.org", Rtype::Txt, rec(&["v=spf1 include:a.x.org -all"])),
            ],
            &[],
            &[],
        );
        let (n, p) = spf_lookups(&net, "x.org", "v=spf1 include:a.x.org include:b.x.org mx -all", &offline(&net)).await;
        assert_eq!(n, vals(&["7"]));
        assert_eq!(p, vals(&["include:a.x.org includes itself (permerror)", "include:b.x.org has no SPF record (permerror)"]));
        // a long chain: counted past 10, then stopped
        let chain: Vec<(String, Rtype, Dns)> = (0..30)
            .map(|i| (format!("s{i}.x.org"), Rtype::Txt, Dns::Records(vec![format!("v=spf1 include:s{}.x.org -all", i + 1)])))
            .collect();
        let chain: Vec<(&str, Rtype, Dns)> = chain.iter().map(|(a, b, c)| (a.as_str(), *b, c.clone())).collect();
        let (n, _) = spf_lookups(&Fake::new(&chain, &[], &[]), "x.org", "v=spf1 include:s0.x.org -all", &offline(&Fake::default())).await;
        let Fact::Values(v) = n else { panic!() };
        assert!(v[0].parse::<usize>().unwrap() > 10, "{v:?}");
        // an include that cannot be read makes the count unknown
        let net = Fake::new(&[("a.x.org", Rtype::Txt, Dns::Failed("timed out".into()))], &[], &[]);
        let (n, _) = spf_lookups(&net, "x.org", "v=spf1 include:a.x.org -all", &offline(&net)).await;
        assert!(matches!(n, Fact::Unchecked(_)));
    }

    #[tokio::test]
    async fn an_include_side_by_side_counts_each_time() {
        let net = Fake::new(
            &[
                ("a.x.org", Rtype::Txt, rec(&["v=spf1 include:c.x.org -all"])),
                ("b.x.org", Rtype::Txt, rec(&["v=spf1 include:c.x.org -all"])),
                ("c.x.org", Rtype::Txt, rec(&["v=spf1 a mx -all"])),
            ],
            &[],
            &[],
        );
        let (n, p) = spf_lookups(&net, "x.org", "v=spf1 include:a.x.org include:b.x.org -all", &offline(&net)).await;
        assert_eq!((n, p), (vals(&["8"]), Fact::none()));
    }

    const SERVERS: &str = r#"{"services":[[["org","example"],["https://rdap.test.net/"]]]}"#;

    /// Made-up registries for .org and .example.
    fn registries(dns: &[(&str, Rtype, Dns)], domains: &[(&str, Result<Response, Miss>)]) -> Fake {
        let mut dns = dns.to_vec();
        dns.push(("data.iana.org", Rtype::A, rec(&["93.184.215.20"])));
        dns.push(("rdap.test.net", Rtype::A, rec(&["93.184.215.21"])));
        let mut http = vec![("https://data.iana.org/rdap/dns.json", file(200, SERVERS))];
        http.extend_from_slice(domains);
        Fake::new(&dns, &[], &http)
    }

    #[tokio::test]
    async fn the_registration_is_told_once_at_the_domain() {
        let registration = r#"{"objectClassName":"domain","status":["client transfer prohibited"],
            "events":[{"eventAction":"expiration","eventDate":"2027-02-01T00:00:00Z"}],
            "entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Shop Ltd"]]]}]}"#;
        let soa = rec(&["primary a, contact b"]);
        let net = registries(
            &[
                ("x.org", Rtype::Soa, soa.clone()),
                ("www.x.org", Rtype::Txt, rec(&["a"])),
                ("dev.x.org", Rtype::Soa, soa.clone()),
                ("y.de", Rtype::Soa, soa),
            ],
            &[("https://rdap.test.net/domain/x.org", file(200, registration)), ("https://rdap.test.net/domain/dev.x.org", file(404, "{}"))],
        );
        let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let hosts = collect(&net, &names(&["www.x.org", "x.org", "y.de"]), &Options::default()).await;
        assert!(!hosts[0].facts.keys().any(|k| k.starts_with("reg.")));
        assert_eq!(get(&hosts[1], "reg.domain"), &vals(&["x.org"]));
        assert_eq!(get(&hosts[1], "reg.registrar"), &vals(&["Shop Ltd"]));
        assert_eq!(get(&hosts[1], "reg.expires"), &vals(&["2027-02-01T00:00:00Z"]));
        assert_eq!(get(&hosts[2], "reg.domain"), &vals(&["the .de registry publishes no data"]));
        // a zone of its own under the domain, checked alone
        let hosts = collect(&net, &names(&["dev.x.org"]), &Options::default()).await;
        assert_eq!(get(&hosts[0], "reg.domain"), &vals(&["x.org"]));
        assert_eq!(net.asked().iter().filter(|a| a.contains("dns.json")).count(), 2, "once per run");
        // a registry that is busy is unknown, not gone
        let net =
            registries(&[("x.org", Rtype::Soa, rec(&["primary a, contact b"]))], &[("https://rdap.test.net/domain/x.org", file(429, ""))]);
        let hosts = collect(&net, &names(&["x.org"]), &Options::default()).await;
        assert!(matches!(get(&hosts[0], "reg.domain"), Fact::Unchecked(w) if w.contains("slow down")));
        // and nobody is asked without leave
        let net = registries(&[("x.org", Rtype::Soa, rec(&["primary a, contact b"]))], &[]);
        collect(&net, &names(&["x.org"]), &Options { registry: false, ..Options::default() }).await;
        assert!(!net.asked().iter().any(|a| a.contains("rdap")), "{:?}", net.asked());
    }

    #[tokio::test]
    async fn the_list_of_registries_is_kept_for_a_week() {
        let dir = tempfile::tempdir().unwrap();
        let opts = Options { cache: Some(dir.path().join("sub")), ..Options::default() };
        let net =
            registries(&[("x.org", Rtype::Soa, rec(&["primary a, contact b"]))], &[("https://rdap.test.net/domain/x.org", file(404, ""))]);
        for _ in 0..2 {
            Registry::new(&net, &opts).domain("x.org").await.unwrap();
        }
        assert_eq!(net.asked().iter().filter(|a| a.contains("dns.json")).count(), 1);
    }

    #[tokio::test]
    async fn targets_nobody_has_registered() {
        let net = registries(
            &[
                ("x.org", Rtype::Ns, rec(&["ns1.gone.example"])),
                ("x.org", Rtype::Mx, rec(&["10 mx.taken.example", "20 a.host.co.uk"])),
                ("x.org", Rtype::Txt, rec(&["v=spf1 include:_spf.gone.example -all"])),
                ("taken.example", Rtype::Soa, rec(&["primary a, contact b"])),
            ],
            &[("https://rdap.test.net/domain/gone.example", file(404, "{}")), ("https://rdap.test.net/domain/x.org", file(404, "{}"))],
        );
        let h = &collect(&net, &["x.org".to_string()], &Options::default()).await[0];
        assert_eq!(get(h, "dns.NS hosts"), &vals(&["ns1.gone.example: does not exist, gone.example is not registered"]));
        assert_eq!(get(h, "dns.MX hosts"), &vals(&["a.host.co.uk: does not exist", "mx.taken.example: does not exist"]));
        assert_eq!(get(h, "mail.SPF problems"), &vals(&["include:_spf.gone.example does not exist, gone.example is not registered"]));
        let ids: Vec<&str> = crate::checks::check(h, 0).iter().map(|f| f.id).collect();
        for want in ["dns.ns-missing", "dns.mx-missing", "mail.spf-broken"] {
            assert!(ids.contains(&want), "{want} missing: {ids:?}");
        }
    }

    #[tokio::test]
    async fn a_subdomain_is_covered_by_the_dmarc_record_above_it() {
        let net = Fake::new(
            &[
                ("news.x.org", Rtype::Mx, rec(&["10 news.x.org"])),
                ("news.x.org", Rtype::A, rec(&["93.184.215.14"])),
                ("_dmarc.x.org", Rtype::Txt, rec(&["v=DMARC1; p=reject; sp=quarantine"])),
            ],
            &[],
            &[],
        );
        let h = one(&net, "news.x.org", &Options::default(), &["news.x.org"]).await;
        assert_eq!(get(&h, "mail.DMARC"), &Fact::none());
        assert_eq!(get(&h, "mail.DMARC above"), &vals(&["x.org: v=DMARC1; p=reject; sp=quarantine"]));
        assert!(!crate::checks::check(&h, 0).iter().any(|f| f.id.contains("dmarc")));
    }

    #[tokio::test]
    async fn mta_sts_needs_a_policy_that_senders_can_use() {
        let url = "https://mta-sts.x.org/.well-known/mta-sts.txt";
        let policy = |answer: Result<Response, Miss>| {
            Fake::new(
                &[
                    ("x.org", Rtype::Mx, rec(&["10 mail.x.org"])),
                    ("mail.x.org", Rtype::A, rec(&["93.184.215.15"])),
                    ("_mta-sts.x.org", Rtype::Txt, rec(&["v=STSv1; id=1;"])),
                    ("mta-sts.x.org", Rtype::A, rec(&["93.184.215.16"])),
                ],
                &[],
                &[(url, answer)],
            )
        };
        let ids = |h: &Host| crate::checks::check(h, 0).iter().map(|f| f.id).filter(|i| i.contains("sts")).collect::<Vec<_>>();
        let good = "version: STSv1\nmode: enforce\nmx: *.x.org\nmax_age: 86400\n";
        let h = one_with(&policy(file(200, good)), "x.org").await;
        assert_eq!(get(&h, "mail.MTA-STS policy"), &vals(&["mode: enforce", "mx: *.x.org"]));
        assert!(ids(&h).is_empty());
        let h = one_with(&policy(file(200, &good.replace("*.x.org", "old.x.org"))), "x.org").await;
        assert_eq!(ids(&h), ["mail.mta-sts-mismatch"]);
        for bad in [
            file(404, ""),
            ok(301, Some("https://x.org/"), None),
            file(200, "<html>"),
            Ok(Response { trust: Err("the certificate expired".into()), ..file(200, good).unwrap() }),
        ] {
            let h = one_with(&policy(bad), "x.org").await;
            assert_eq!(ids(&h), ["mail.mta-sts-broken"], "{:?}", get(&h, "mail.MTA-STS policy"));
        }
        let h = one_with(&policy(Err(late("no answer within 10 s"))), "x.org").await;
        assert!(matches!(get(&h, "mail.MTA-STS policy"), Fact::Unchecked(_)));
    }

    #[test]
    fn locations() {
        let base = Url { https: true, host: "x.org".into(), port: 443, path: "/a/b".into() };
        let r = |l: &str| resolve(&base, l).map(|u| u.show());
        assert_eq!(r("https://WWW.x.org").as_deref(), Some("https://www.x.org/"));
        assert_eq!(r("http://user:pw@x.org:8080/p?q#f").as_deref(), Some("http://x.org:8080/p?q"));
        assert_eq!(r("//cdn.x.org/z").as_deref(), Some("https://cdn.x.org/z"));
        assert_eq!(r("/root").as_deref(), Some("https://x.org/root"));
        assert_eq!(r("c").as_deref(), Some("https://x.org/a/c"));
        assert_eq!(r("javascript:alert(1)"), None);
        assert_eq!(r("ftp://x.org/"), None);
        assert_eq!(r("http://[::1]/"), None);
        assert_eq!(r("http://10.0.0.1/"), None);
        assert!(in_scope("www.x.org", &scope(&["www.x.org".into()])));
        assert!(in_scope("x.org", &scope(&["www.x.org".into()])));
        assert!(!in_scope("evilx.org", &scope(&["x.org".into()])));
    }

    #[test]
    fn dkim_keys_are_shortened() {
        assert_eq!(dkim_summary("v=DKIM1; k=rsa; p="), "v=DKIM1; k=rsa; p= (revoked)");
        let s = dkim_summary("v=DKIM1; k=rsa; p=MIIBIjAN BgkqhkiG");
        assert!(s.starts_with("v=DKIM1; k=rsa; p=<16 characters, sha256 "), "{s}");
    }
}
