//! Turns what the network says about each name into facts. A failure is always "could not
//! check" with the reason, never "none": an unreachable server must not look like a clean one.

use crate::headers::{self, Page};
use crate::mail;
use crate::model::{Fact, Host};
use crate::net::{Dns, Net, Rtype, not_public};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

/// How many names are checked at the same time.
pub const PARALLEL: usize = 8;
/// Redirects followed from one start address.
pub const MAX_REDIRECTS: usize = 10;
/// SPF records fetched while counting lookups (RFC 7208 allows 10 lookups; a few more are
/// read so that "more than 10" is certain).
const SPF_FETCHES: usize = 16;
/// MX hosts checked for existence.
const MX_HOSTS: usize = 10;

#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Connect to private, loopback and link-local addresses too (your own internal names).
    pub allow_private: bool,
    /// DKIM selectors to read for every name, such as `google` or `selector1`.
    pub dkim: Vec<String>,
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
    out.into_iter()
        .map(|v| v.expect("every task answers"))
        .collect()
}

/// The domains redirects may be followed into: each name given, without a leading `www.`,
/// and everything under it.
pub fn scope(names: &[String]) -> Vec<String> {
    let mut v: Vec<String> = names
        .iter()
        .map(|n| n.strip_prefix("www.").unwrap_or(n).to_string())
        .collect();
    v.sort();
    v.dedup();
    v
}

fn in_scope(host: &str, scope: &[String]) -> bool {
    scope
        .iter()
        .any(|r| host == r || host.ends_with(&format!(".{r}")))
}

/// Checks every name, a few at a time, in the order given.
pub async fn collect<N: Net>(net: &N, names: &[String], opts: &Options) -> Vec<Host> {
    let scope = scope(names);
    let mut hosts = Vec::new();
    for chunk in names.chunks(PARALLEL) {
        let futs: Vec<BoxFut<Host>> = chunk
            .iter()
            .map(|n| {
                let (net, n, opts, scope) = (net.clone(), n.clone(), opts.clone(), scope.clone());
                Box::pin(async move { host(&net, &n, &opts, &scope).await }) as BoxFut<Host>
            })
            .collect();
        hosts.extend(all(futs).await);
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

const TYPES: [Rtype; 9] = [
    Rtype::A,
    Rtype::Aaaa,
    Rtype::Cname,
    Rtype::Mx,
    Rtype::Ns,
    Rtype::Txt,
    Rtype::Caa,
    Rtype::Ds,
    Rtype::Soa,
];

pub async fn host<N: Net>(net: &N, name: &str, opts: &Options, scope: &[String]) -> Host {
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

    let exists = answers
        .iter()
        .any(|a| matches!(a, Dns::Records(_) | Dns::NoData));
    let gone = !exists && answers.iter().any(|a| matches!(a, Dns::NoName));
    if gone {
        h.set("dns.name", Fact::one("does not exist"));
        return h;
    }
    if !exists {
        let why = answers
            .iter()
            .find_map(|a| match a {
                Dns::Failed(w) => Some(w.clone()),
                _ => None,
            })
            .unwrap_or_default();
        h.set("dns.name", Fact::Unchecked(format!("DNS: {why}")));
        return h;
    }
    h.set("dns.name", Fact::one("exists"));
    for &t in &TYPES {
        if t == Rtype::Txt {
            continue;
        }
        h.set(&format!("dns.{}", t.label()), dns_fact(get(t)));
    }
    match get(Rtype::Txt) {
        Dns::Records(v) => {
            let (spf, other): (Vec<String>, Vec<String>) =
                v.iter().cloned().partition(|t| mail::is_spf(t));
            h.set("dns.TXT", Fact::values(other));
            h.set("mail.SPF", Fact::values(spf));
        }
        d => {
            h.set("dns.TXT", dns_fact(d));
            h.set("mail.SPF", dns_fact(d));
        }
    }

    // A CNAME to a name that does not exist can be taken over by whoever registers it.
    if let Dns::Records(targets) = get(Rtype::Cname) {
        let mut v = Vec::new();
        let mut failed = None;
        for t in targets.iter().take(4) {
            match exists_name(net, t).await {
                Ok(true) => v.push(format!("{t}: exists")),
                Ok(false) => v.push(format!("{t}: does not exist")),
                Err(e) => failed = Some(e),
            }
        }
        h.set(
            "dns.CNAME target",
            match failed {
                Some(e) => Fact::Unchecked(e),
                None => Fact::values(v),
            },
        );
    }
    if let Dns::Records(mx) = get(Rtype::Mx) {
        let mut v = Vec::new();
        let mut failed = None;
        for m in mx.iter().take(MX_HOSTS) {
            let host = m.split_whitespace().nth(1).unwrap_or("");
            if host.is_empty() || host == "." {
                continue; // null MX (RFC 7505): "no mail here"
            }
            match exists_name(net, host).await {
                Ok(true) => v.push(format!("{host}: exists")),
                Ok(false) => v.push(format!("{host}: does not exist")),
                Err(e) => failed = Some(e),
            }
        }
        h.set(
            "dns.MX hosts",
            match failed {
                Some(e) => Fact::Unchecked(e),
                None => Fact::values(v),
            },
        );
    }

    mail_facts(net, &mut h, name, opts).await;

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
    web_facts(net, &mut h, name, &addrs, unknown, opts, scope).await;
    h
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
    t.trim_start()
        .get(..p.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(p))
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

async fn mail_facts<N: Net>(net: &N, h: &mut Host, name: &str, opts: &Options) {
    h.set(
        "mail.DMARC",
        txt_at(net, &format!("_dmarc.{name}"), mail::is_dmarc).await,
    );
    h.set(
        "mail.MTA-STS",
        txt_at(net, &format!("_mta-sts.{name}"), |t| {
            starts_ci(t, "v=STSv1")
        })
        .await,
    );
    h.set(
        "mail.TLS-RPT",
        txt_at(net, &format!("_smtp._tls.{name}"), |t| {
            starts_ci(t, "v=TLSRPTv1")
        })
        .await,
    );
    for sel in &opts.dkim {
        let f = match txt_at(net, &format!("{sel}._domainkey.{name}"), |t| {
            starts_ci(t, "v=DKIM1") || t.contains("p=")
        })
        .await
        {
            Fact::Values(v) => Fact::values(v.iter().map(|r| dkim_summary(r)).collect()),
            u => u,
        };
        h.set(&format!("mail.DKIM {sel}"), f);
    }
    // SPF lookups, counted the way receivers count them (RFC 7208 4.6.4).
    if let Some([spf]) = h.get("mail.SPF").map(<[String]>::to_vec).as_deref() {
        let (count, problems) = spf_lookups(net, name, spf).await;
        h.set("mail.SPF lookups", count);
        h.set("mail.SPF problems", problems);
    }
}

/// How many DNS lookups an SPF check needs, following include: and redirect=.
pub async fn spf_lookups<N: Net>(net: &N, name: &str, record: &str) -> (Fact, Fact) {
    let mut problems = Vec::new();
    let first = mail::parse_spf(record);
    problems.extend(first.errors.iter().map(|e| format!("{name}: {e}")));
    problems.extend(first.notes.iter().map(|e| format!("{name}: {e}")));
    let mut count = 0usize;
    let mut queue: Vec<(String, String)> = Vec::new(); // (kind, domain)
    for (kind, target) in &first.lookups {
        count += 1;
        if let Some(t) = target {
            queue.push((kind.clone(), t.clone()));
        }
    }
    let mut seen = BTreeSet::from([name.to_string()]);
    let mut fetched = 0;
    let mut qi = 0;
    while qi < queue.len() {
        let (kind, d) = queue[qi].clone();
        qi += 1;
        if count > 10 && fetched >= SPF_FETCHES {
            break;
        }
        if d.contains('%') {
            problems.push(format!("{kind}:{d} uses a macro; not followed"));
            continue;
        }
        if !seen.insert(d.clone()) {
            problems.push(format!("{kind}:{d} is included more than once (or loops)"));
            continue;
        }
        if fetched >= SPF_FETCHES {
            break;
        }
        fetched += 1;
        let recs = match net.dns(&d, Rtype::Txt).await {
            Dns::Records(v) => v
                .into_iter()
                .filter(|t| mail::is_spf(t))
                .collect::<Vec<_>>(),
            Dns::NoData | Dns::NoName => Vec::new(),
            Dns::Failed(w) => {
                return (
                    Fact::Unchecked(format!("DNS for {d}: {w}")),
                    Fact::values(problems),
                );
            }
        };
        match recs.as_slice() {
            [] => problems.push(format!("{kind}:{d} has no SPF record (permerror)")),
            [one] => {
                let s = mail::parse_spf(one);
                problems.extend(s.errors.iter().map(|e| format!("{d}: {e}")));
                for (k, t) in s.lookups {
                    count += 1;
                    if let Some(t) = t {
                        queue.push((k, t));
                    }
                }
            }
            _ => problems.push(format!("{d} has more than one SPF record (permerror)")),
        }
    }
    (Fact::one(count.to_string()), Fact::values(problems))
}

fn timed_out(e: &str) -> bool {
    e.contains("timed out") || e.contains("no answer within")
}

/// Each address once, then the first again: a single retry, used only after a timeout.
fn attempts(addrs: &[IpAddr]) -> Vec<IpAddr> {
    let mut v = addrs.to_vec();
    if let Some(&first) = addrs.first() {
        v.push(first);
    }
    v
}

fn is_refused(e: &str) -> bool {
    e.starts_with("connection refused")
}

async fn web_facts<N: Net>(
    net: &N,
    h: &mut Host,
    name: &str,
    addrs: &[IpAddr],
    unknown: Option<String>,
    opts: &Options,
    scope: &[String],
) {
    let pick = |addrs: &[IpAddr]| -> Result<Vec<IpAddr>, String> {
        let mut ok: Vec<IpAddr> = addrs
            .iter()
            .copied()
            .filter(|a| opts.allow_private || not_public(*a).is_none())
            .collect();
        if ok.is_empty() {
            let a = addrs[0];
            return Err(format!(
                "{a} is {}: not connected to (use --allow-private for your own internal names)",
                not_public(a).unwrap_or("not public")
            ));
        }
        // IPv4 first: many networks still cannot reach IPv6.
        ok.sort_by_key(|a| (a.is_ipv6(), *a));
        ok.truncate(2);
        Ok(ok)
    };
    if addrs.is_empty() {
        let f = match unknown {
            Some(w) => Fact::Unchecked(w),
            None => Fact::one("no address"),
        };
        for k in ["tls.certificate", "web.http", "web.https"] {
            h.set(k, f.clone());
        }
        return;
    }
    let targets = match pick(addrs) {
        Ok(t) => t,
        Err(why) => {
            for k in ["tls.certificate", "web.http", "web.https"] {
                h.set(k, Fact::Unchecked(why.clone()));
            }
            return;
        }
    };

    // The certificate.
    let mut last = String::new();
    let mut cert = None;
    for a in attempts(&targets) {
        if !last.is_empty() && !timed_out(&last) && a == targets[0] {
            break; // the retry is only for timeouts
        }
        match net.cert(name, a).await {
            Ok(c) => {
                cert = Some(c);
                break;
            }
            Err(e) => last = e,
        }
    }
    match cert {
        Some(c) => {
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
        None if is_refused(&last) => {
            h.set("tls.certificate", Fact::one("no HTTPS (port 443 refused)"))
        }
        None => h.set("tls.certificate", Fact::Unchecked(last)),
    }

    // Where http:// and https:// lead.
    for https in [false, true] {
        let key = if https { "web.https" } else { "web.http" };
        let Followed { chain, hsts, page } = follow(net, name, https, &targets, opts, scope).await;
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
    jiff::Timestamp::from_second(t)
        .map(|t| t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|_| t.to_string())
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
        let path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        Some(Url {
            https,
            host,
            port,
            path,
        })
    };
    let lower = loc.to_ascii_lowercase();
    if lower.starts_with("https://") {
        abs(true, &loc[8..])
    } else if lower.starts_with("http://") {
        abs(false, &loc[7..])
    } else if let Some(rest) = loc.strip_prefix("//") {
        abs(base.https, rest)
    } else if loc.contains("://") || lower.starts_with("javascript:") || lower.starts_with("data:")
    {
        None
    } else {
        let path = if loc.starts_with('/') {
            loc.to_string()
        } else {
            let dir = &base.path[..base.path.rfind('/').map_or(0, |i| i + 1)];
            format!("{}{loc}", if dir.is_empty() { "/" } else { dir })
        };
        Some(Url {
            path: path.split('#').next().unwrap_or("/").to_string(),
            ..base.clone()
        })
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
async fn follow<N: Net>(
    net: &N,
    name: &str,
    https: bool,
    first: &[IpAddr],
    opts: &Options,
    scope: &[String],
) -> Followed {
    let mut url = Url {
        https,
        host: name.to_string(),
        port: if https { 443 } else { 80 },
        path: "/".into(),
    };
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
        let mut last = String::new();
        let mut got = None;
        for a in attempts(&addrs) {
            if !last.is_empty() && !timed_out(&last) && a == addrs[0] {
                break; // the retry is only for timeouts
            }
            match net.get(url.https, &url.host, url.port, &url.path, a).await {
                Ok(r) => {
                    got = Some(r);
                    break;
                }
                Err(e) => last = e,
            }
        }
        let Some(r) = got else {
            if hop == 0 {
                return if is_refused(&last) {
                    let what = if https { "no HTTPS" } else { "no HTTP" };
                    Followed {
                        chain: Fact::one(format!("{what} (port {} refused)", url.port)),
                        hsts: None,
                        page: Page::NoHttps,
                    }
                } else {
                    Followed {
                        page: Page::Unknown(last.clone()),
                        chain: Fact::Unchecked(last),
                        hsts: None,
                    }
                };
            }
            if !is_refused(&last) {
                return unknown(&url, &last, hsts);
            }
            steps.push(format!("{} ({last})", url.show()));
            break;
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
                r.location
                    .as_deref()
                    .and_then(|l| l.split_whitespace().next())
                    .unwrap_or("missing")
            ));
            break;
        };
        if !in_scope(&next.host, scope) {
            steps.push(format!(
                "{} (outside the names checked, not followed)",
                next.show()
            ));
            page = Page::NotHere;
            break;
        }
        if hop == MAX_REDIRECTS {
            steps.push(format!(
                "{} (more than {MAX_REDIRECTS} redirects)",
                next.show()
            ));
            break;
        }
        url = next;
    }
    Followed {
        chain: Fact::one(steps.join(" -> ")),
        hsts,
        page,
    }
}

/// A failure on the way is not a fact about the site: it would look like a change now and
/// like another one when it works again.
fn unknown(at: &Url, why: &str, hsts: Option<Option<String>>) -> Followed {
    let at = crate::model::steady("web.https", &at.show());
    let why = format!("{at}: {why}");
    Followed {
        chain: Fact::Unchecked(why.clone()),
        hsts,
        page: Page::Unknown(why),
    }
}

async fn addresses<N: Net>(net: &N, host: &str, opts: &Options) -> Result<Vec<IpAddr>, String> {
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
    let mut ok: Vec<IpAddr> = v
        .iter()
        .copied()
        .filter(|a| opts.allow_private || not_public(*a).is_none())
        .collect();
    if ok.is_empty() {
        return Err(format!(
            "{} is {}: not connected to",
            v[0],
            not_public(v[0]).unwrap_or("")
        ));
    }
    ok.sort_by_key(|a| (a.is_ipv6(), *a));
    ok.truncate(2);
    Ok(ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{Cert, Cookie, Response, Security};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    /// Made-up answers. A name with no entry for a type: NoData if it has any entry, else
    /// NoName. Connections not listed are refused.
    #[derive(Clone, Default)]
    struct Fake {
        dns: Arc<HashMap<(String, Rtype), Dns>>,
        certs: Arc<HashMap<String, Result<Cert, String>>>,
        http: Arc<HashMap<String, Result<Response, String>>>,
        asked: Arc<Mutex<Vec<String>>>,
    }

    impl Fake {
        fn new(
            dns: &[(&str, Rtype, Dns)],
            certs: &[(&str, Result<Cert, String>)],
            http: &[(&str, Result<Response, String>)],
        ) -> Fake {
            Fake {
                dns: Arc::new(
                    dns.iter()
                        .map(|(n, t, d)| ((n.to_string(), *t), d.clone()))
                        .collect(),
                ),
                certs: Arc::new(
                    certs
                        .iter()
                        .map(|(n, c)| (n.to_string(), c.clone()))
                        .collect(),
                ),
                http: Arc::new(
                    http.iter()
                        .map(|(u, r)| (u.to_string(), r.clone()))
                        .collect(),
                ),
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
            if self.dns.keys().any(|(n, _)| n == name) {
                Dns::NoData
            } else {
                Dns::NoName
            }
        }
        async fn cert(&self, host: &str, addr: IpAddr) -> Result<Cert, String> {
            self.asked
                .lock()
                .unwrap()
                .push(format!("cert {host} {addr}"));
            self.certs
                .get(host)
                .cloned()
                .unwrap_or_else(|| Err(format!("connection refused by {addr} port 443")))
        }
        async fn get(
            &self,
            https: bool,
            host: &str,
            port: u16,
            path: &str,
            addr: IpAddr,
        ) -> Result<Response, String> {
            let u = Url {
                https,
                host: host.into(),
                port,
                path: path.into(),
            }
            .show();
            self.asked.lock().unwrap().push(format!("get {u} {addr}"));
            self.http
                .get(&u)
                .cloned()
                .unwrap_or_else(|| Err(format!("connection refused by {addr} port {port}")))
        }
    }

    fn rec(v: &[&str]) -> Dns {
        Dns::Records(v.iter().map(|s| s.to_string()).collect())
    }
    fn ok(status: u16, location: Option<&str>, hsts: Option<&str>) -> Result<Response, String> {
        Ok(Response {
            status,
            location: location.map(Into::into),
            hsts: hsts.map(Into::into),
            security: Security::default(),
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
        host(net, name, opts, &scope(&names)).await
    }
    fn get<'a>(h: &'a Host, k: &str) -> &'a Fact {
        h.facts
            .get(k)
            .unwrap_or_else(|| panic!("{k} missing: {:#?}", h.facts))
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
                (
                    "x.org",
                    Rtype::Txt,
                    rec(&["v=spf1 mx -all", "google-site-verification=1"]),
                ),
                (
                    "x.org",
                    Rtype::Soa,
                    rec(&["primary ns1.x.org, contact h.x.org"]),
                ),
                ("mx.x.org", Rtype::A, rec(&["93.184.215.15"])),
                (
                    "_dmarc.x.org",
                    Rtype::Txt,
                    rec(&["v=DMARC1; p=reject", "unrelated"]),
                ),
                ("www.x.org", Rtype::A, rec(&["93.184.215.14"])),
            ],
            &[("x.org", Ok(cert()))],
            &[
                ("http://x.org/", ok(301, Some("https://x.org/"), None)),
                (
                    "https://x.org/",
                    ok(301, Some("https://www.x.org/"), Some("max-age=63072000")),
                ),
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
        assert_eq!(
            get(&h, "web.http"),
            &vals(&["http://x.org/ 301 -> https://x.org/ 301 -> https://www.x.org/ 200"])
        );
        assert_eq!(get(&h, "web.HSTS"), &vals(&["max-age=63072000"]));
        assert!(
            crate::checks::check(&h, 1_797_000_000)
                .iter()
                .all(|f| f.severity == crate::checks::Severity::Info)
        );
    }

    #[tokio::test]
    async fn dangling_cname_and_missing_mx_host() {
        let net = Fake::new(
            &[
                ("shop.x.org", Rtype::Cname, rec(&["gone.cloudhost.example"])),
                ("shop.x.org", Rtype::A, Dns::NoName),
                (
                    "shop.x.org",
                    Rtype::Mx,
                    rec(&["10 mx.expired.example", "20 ."]),
                ),
            ],
            &[],
            &[],
        );
        let h = one(&net, "shop.x.org", &Options::default(), &["shop.x.org"]).await;
        assert_eq!(get(&h, "dns.name"), &vals(&["exists"]));
        assert_eq!(
            get(&h, "dns.CNAME target"),
            &vals(&["gone.cloudhost.example: does not exist"])
        );
        assert_eq!(
            get(&h, "dns.MX hosts"),
            &vals(&["mx.expired.example: does not exist"])
        );
        assert_eq!(get(&h, "tls.certificate"), &vals(&["no address"]));
        assert_eq!(get(&h, "web.http"), &vals(&["no address"]));
        assert!(net.asked().is_empty(), "nothing to connect to");
    }

    #[tokio::test]
    async fn failures_are_never_none() {
        // Every query fails: the name is unknown, and nothing else is claimed.
        let fail = Dns::Failed("timed out".into());
        let all: Vec<(&str, Rtype, Dns)> =
            TYPES.iter().map(|&t| ("x.org", t, fail.clone())).collect();
        let h = one(
            &Fake::new(&all, &[], &[]),
            "x.org",
            &Options::default(),
            &["x.org"],
        )
        .await;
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
            &[(
                "x.org",
                Err("connecting to 93.184.215.14 port 443 timed out".into()),
            )],
            &[(
                "http://x.org/",
                Err("connecting to 93.184.215.14 port 80 timed out".into()),
            )],
        );
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        assert!(
            matches!(get(&h, "tls.certificate"), Fact::Unchecked(w) if w.contains("timed out"))
        );
        assert!(matches!(get(&h, "web.http"), Fact::Unchecked(_)));
        assert_eq!(
            get(&h, "web.https"),
            &vals(&["no HTTPS (port 443 refused)"])
        );
        assert_eq!(get(&h, "web.HSTS"), &Fact::none());
    }

    /// Fails the first time it is asked, then answers.
    #[derive(Clone, Default)]
    struct Flaky(Arc<Mutex<u32>>, Fake);
    impl Net for Flaky {
        async fn dns(&self, name: &str, t: Rtype) -> Dns {
            self.1.dns(name, t).await
        }
        async fn cert(&self, host: &str, addr: IpAddr) -> Result<Cert, String> {
            let n = {
                let mut n = self.0.lock().unwrap();
                *n += 1;
                *n
            };
            if n == 1 {
                Err("TLS handshake with x timed out".into())
            } else {
                self.1.cert(host, addr).await
            }
        }
        async fn get(
            &self,
            https: bool,
            host: &str,
            port: u16,
            path: &str,
            addr: IpAddr,
        ) -> Result<Response, String> {
            self.1.get(https, host, port, path, addr).await
        }
    }

    #[tokio::test]
    async fn one_retry_after_a_timeout_only() {
        let fake = Fake::new(
            &[("x.org", Rtype::A, rec(&["93.184.215.14"]))],
            &[("x.org", Ok(cert()))],
            &[],
        );
        let h = one_with(&Flaky(Arc::default(), fake.clone()), "x.org").await;
        assert_eq!(get(&h, "tls.certificate"), &vals(&["ab"]));
        // refused is not retried
        let fake = Fake::new(&[("x.org", Rtype::A, rec(&["93.184.215.14"]))], &[], &[]);
        let h = one(&fake, "x.org", &Options::default(), &["x.org"]).await;
        let gets = fake
            .asked()
            .iter()
            .filter(|a| a.starts_with("get http://"))
            .count();
        assert_eq!(gets, 1, "{:?}", fake.asked());
        assert_eq!(get(&h, "web.http"), &vals(&["no HTTP (port 80 refused)"]));
    }

    async fn one_with<N: Net>(net: &N, name: &str) -> Host {
        host(net, name, &Options::default(), &scope(&[name.to_string()])).await
    }

    #[tokio::test]
    async fn private_addresses_are_not_connected_to() {
        let net = Fake::new(
            &[("intranet.x.org", Rtype::A, rec(&["10.0.0.5"]))],
            &[("intranet.x.org", Ok(cert()))],
            &[],
        );
        let h = one(
            &net,
            "intranet.x.org",
            &Options::default(),
            &["intranet.x.org"],
        )
        .await;
        assert!(
            matches!(get(&h, "tls.certificate"), Fact::Unchecked(w) if w.contains("--allow-private"))
        );
        assert!(net.asked().is_empty(), "{:?}", net.asked());
        let opts = Options {
            allow_private: true,
            ..Options::default()
        };
        let h = one(&net, "intranet.x.org", &opts, &["intranet.x.org"]).await;
        assert_eq!(get(&h, "tls.certificate"), &vals(&["ab"]));
        // a public name may not redirect into a private address either
        let net = Fake::new(
            &[
                ("x.org", Rtype::A, rec(&["93.184.215.14"])),
                ("admin.x.org", Rtype::A, rec(&["169.254.169.254"])),
            ],
            &[],
            &[(
                "http://x.org/",
                ok(302, Some("http://admin.x.org/latest/meta-data/"), None),
            )],
        );
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        let Fact::Values(v) = get(&h, "web.http") else {
            panic!()
        };
        assert!(
            v[0].ends_with(
                "(169.254.169.254 is link-local (cloud metadata lives here): not connected to)"
            ),
            "{v:?}"
        );
        assert!(!net.asked().iter().any(|a| a.contains("169.254")));
    }

    fn page(status: u16, location: Option<&str>, security: Security) -> Result<Response, String> {
        Ok(Response {
            status,
            location: location.map(Into::into),
            hsts: None,
            security,
        })
    }

    fn header_net(https: &[(&str, Result<Response, String>)]) -> Fake {
        Fake::new(&[("x.org", Rtype::A, rec(&["93.184.215.14"]))], &[], https)
    }

    #[tokio::test]
    async fn headers_come_from_the_page_the_https_chain_ends_on() {
        let redirector = Security {
            server: Some("redirector".into()),
            ..Security::default()
        };
        let site = Security {
            csp: Some("default-src 'self'".into()),
            frame_options: Some("DENY".into()),
            server: Some("nginx".into()),
            cookies: vec![Cookie {
                name: "sid".into(),
                secure: true,
                http_only: true,
                same_site: Some("Lax".into()),
            }],
            ..Security::default()
        };
        // the plain-http answer carries a header too: it must not be read as the page's
        let plain = Security {
            powered_by: Some("PHP/7.4.3".into()),
            ..Security::default()
        };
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
        assert_eq!(
            get(&h, "web.cookies"),
            &vals(&["sid: Secure; HttpOnly; SameSite=Lax"])
        );
    }

    #[tokio::test]
    async fn a_page_that_was_not_reached_is_never_a_missing_header() {
        // the final page is an error page
        let net = header_net(&[
            ("http://x.org/", ok(200, None, None)),
            ("https://x.org/", ok(503, None, None)),
        ]);
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        for k in headers::KEYS {
            assert_eq!(
                get(&h, k),
                &Fact::Unchecked("the page answered 503".into()),
                "{k}"
            );
        }
        // a step on the way that failed is unknown, not a new place it leads to
        let net = header_net(&[
            ("http://x.org/", ok(200, None, None)),
            ("https://x.org/", ok(301, Some("/a?t=secret"), None)),
            (
                "https://x.org/a?t=secret",
                Err("no answer within 10 s".into()),
            ),
        ]);
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        let why = Fact::Unchecked("https://x.org/a?...: no answer within 10 s".into());
        assert_eq!(get(&h, "web.https"), &why);
        assert_eq!(get(&h, "web.CSP"), &why);
        // a chain that leaves the names checked, and a name without a page, are lasting states:
        // nothing to judge, and nothing that could not be checked
        for status in [401, 403, 404] {
            let net = header_net(&[
                ("http://x.org/", ok(200, None, None)),
                ("https://x.org/", ok(status, None, None)),
            ]);
            let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
            assert!(!h.facts.values().any(|f| matches!(f, Fact::Unchecked(_))));
            assert!(!h.facts.contains_key("web.CSP"));
        }
        let net = header_net(&[
            ("http://x.org/", ok(200, None, None)),
            (
                "https://x.org/",
                ok(301, Some("https://other.example/"), None),
            ),
        ]);
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        assert!(!h.facts.contains_key("web.CSP") && !h.facts.contains_key("web.cookies"));
        assert!(!h.facts.values().any(|f| matches!(f, Fact::Unchecked(_))));
        // a chain that loops
        let net = header_net(&[
            ("http://x.org/", ok(200, None, None)),
            ("https://x.org/", ok(302, Some("/"), None)),
        ]);
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        assert!(matches!(get(&h, "web.CSP"), Fact::Unchecked(_)));
        // a redirect from https to plain http is not a page to judge
        let net = header_net(&[
            ("http://x.org/", ok(200, None, None)),
            ("https://x.org/", ok(302, Some("http://x.org/"), None)),
        ]);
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
        let net = header_net(&[
            ("http://x.org/", ok(200, None, None)),
            ("https://x.org/", Err("no answer within 10 s".into())),
        ]);
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        assert!(matches!(get(&h, "web.CSP"), Fact::Unchecked(_)));
    }

    #[tokio::test]
    async fn redirects_stay_in_scope_and_stop() {
        let net = Fake::new(
            &[("x.org", Rtype::A, rec(&["93.184.215.14"]))],
            &[],
            &[
                (
                    "http://x.org/",
                    ok(301, Some("https://evil.example/phish"), None),
                ),
                ("https://x.org/", ok(302, Some("/a"), None)),
                ("https://x.org/a", ok(302, Some("//x.org/"), None)),
            ],
        );
        let h = one(&net, "x.org", &Options::default(), &["x.org"]).await;
        assert_eq!(
            get(&h, "web.http"),
            &vals(&[
                "http://x.org/ 301 -> https://evil.example/phish (outside the names checked, not followed)"
            ])
        );
        assert_eq!(
            get(&h, "web.https"),
            &vals(&["https://x.org/ 302 -> https://x.org/a 302 -> https://x.org/ (loops)"])
        );
        assert!(!net.asked().iter().any(|a| a.contains("evil")));
    }

    #[tokio::test]
    async fn spf_lookups_through_includes() {
        let net = Fake::new(
            &[
                (
                    "a.x.org",
                    Rtype::Txt,
                    rec(&["v=spf1 include:c.x.org a a -all"]),
                ),
                ("b.x.org", Rtype::Txt, rec(&["not spf"])),
                ("c.x.org", Rtype::Txt, rec(&["v=spf1 include:a.x.org -all"])),
            ],
            &[],
            &[],
        );
        let (n, p) = spf_lookups(
            &net,
            "x.org",
            "v=spf1 include:a.x.org include:b.x.org mx -all",
        )
        .await;
        assert_eq!(n, vals(&["7"]));
        assert_eq!(
            p,
            vals(&[
                "include:a.x.org is included more than once (or loops)",
                "include:b.x.org has no SPF record (permerror)"
            ])
        );
        // a long chain: counted past 10, then stopped
        let chain: Vec<(String, Rtype, Dns)> = (0..30)
            .map(|i| {
                (
                    format!("s{i}.x.org"),
                    Rtype::Txt,
                    Dns::Records(vec![format!("v=spf1 include:s{}.x.org -all", i + 1)]),
                )
            })
            .collect();
        let chain: Vec<(&str, Rtype, Dns)> = chain
            .iter()
            .map(|(a, b, c)| (a.as_str(), *b, c.clone()))
            .collect();
        let (n, _) = spf_lookups(
            &Fake::new(&chain, &[], &[]),
            "x.org",
            "v=spf1 include:s0.x.org -all",
        )
        .await;
        let Fact::Values(v) = n else { panic!() };
        assert!(v[0].parse::<usize>().unwrap() > 10, "{v:?}");
        // an include that cannot be read makes the count unknown
        let net = Fake::new(
            &[("a.x.org", Rtype::Txt, Dns::Failed("timed out".into()))],
            &[],
            &[],
        );
        let (n, _) = spf_lookups(&net, "x.org", "v=spf1 include:a.x.org -all").await;
        assert!(matches!(n, Fact::Unchecked(_)));
    }

    #[test]
    fn locations() {
        let base = Url {
            https: true,
            host: "x.org".into(),
            port: 443,
            path: "/a/b".into(),
        };
        let r = |l: &str| resolve(&base, l).map(|u| u.show());
        assert_eq!(
            r("https://WWW.x.org").as_deref(),
            Some("https://www.x.org/")
        );
        assert_eq!(
            r("http://user:pw@x.org:8080/p?q#f").as_deref(),
            Some("http://x.org:8080/p?q")
        );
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
        assert_eq!(
            dkim_summary("v=DKIM1; k=rsa; p="),
            "v=DKIM1; k=rsa; p= (revoked)"
        );
        let s = dkim_summary("v=DKIM1; k=rsa; p=MIIBIjAN BgkqhkiG");
        assert!(
            s.starts_with("v=DKIM1; k=rsa; p=<16 characters, sha256 "),
            "{s}"
        );
    }
}
