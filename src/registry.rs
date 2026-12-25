//! What the registry of a domain publishes about it over RDAP (RFC 9082 and 9083): until when
//! it is paid for, through which registrar, and whether it is locked or about to be deleted.

use crate::collect::{self, Options};
use crate::model::{Fact, Host};
use crate::net::{Ask, Dns, Net, Rtype};
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::sync::OnceCell;

const SERVERS: (&str, &str) = ("data.iana.org", "/rdap/dns.json");
const CACHE_FILE: &str = "rdap-servers.json";
/// The list changes a few times a month, and IANA asks programs to keep it.
const CACHE_DAYS: u64 = 7;
const MAX_REDIRECTS: usize = 3;

/// What the registry says about one domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Found(Registration),
    NotFound,
    /// The registry of this ending has no public RDAP server.
    NoServer,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Registration {
    pub registrar: Option<String>,
    /// RFC 3339, UTC. Some registries do not publish it.
    pub expires: Option<String>,
    pub status: Vec<String>,
}

/// (endings, https servers)
type Servers = Vec<(Vec<String>, Vec<String>)>;
type Shared<T> = Arc<OnceCell<Result<T, String>>>;

/// Asks each registry once per domain and run.
#[derive(Clone)]
pub struct Registry<N: Net> {
    net: N,
    opts: Options,
    servers: Shared<Servers>,
    answers: Arc<Mutex<HashMap<String, Shared<Answer>>>>,
}

impl<N: Net> Registry<N> {
    pub fn new(net: &N, opts: &Options) -> Registry<N> {
        Registry { net: net.clone(), opts: opts.clone(), servers: Arc::default(), answers: Arc::default() }
    }

    pub async fn domain(&self, name: &str) -> Result<Answer, String> {
        let cell = self.answers.lock().unwrap().entry(name.to_string()).or_default().clone();
        cell.get_or_init(|| self.ask(name)).await.clone()
    }

    async fn ask(&self, name: &str) -> Result<Answer, String> {
        let servers = self.servers.get_or_init(|| self.servers()).await.as_ref().map_err(String::clone)?;
        let Some(base) = server(servers, name) else { return Ok(Answer::NoServer) };
        let (status, body) = self.fetch(&format!("{base}domain/{name}")).await?;
        match status {
            200 => parse(&body).map(Answer::Found),
            404 => Ok(Answer::NotFound),
            // Some registries answer this for names that nobody can register there.
            400 | 422 => Ok(Answer::NotFound),
            429 => Err("the domain registry asked to slow down".into()),
            other => Err(format!("the domain registry answered {other}")),
        }
    }

    async fn servers(&self) -> Result<Servers, String> {
        let file = self.opts.cache.as_ref().map(|d| d.join(CACHE_FILE));
        let kept = file.as_deref().and_then(|f| std::fs::read(f).ok()).and_then(|b| parse_servers(&b).ok());
        if let (Some(kept), true) = (&kept, file.as_deref().is_some_and(is_fresh)) {
            return Ok(kept.clone());
        }
        let got = match self.fetch(&format!("https://{}{}", SERVERS.0, SERVERS.1)).await {
            Ok((200, body)) => parse_servers(&body).map(|s| (s, body)),
            Ok((status, _)) => Err(format!("{} answered {status}", SERVERS.0)),
            Err(e) => Err(e),
        };
        match (got, kept) {
            (Ok((servers, body)), _) => {
                // Only a copy: without it the next run asks again.
                if let Some(f) = &file {
                    let _ = f.parent().map(std::fs::create_dir_all);
                    let _ = std::fs::write(f, body);
                }
                Ok(servers)
            }
            (Err(_), Some(old)) => Ok(old),
            (Err(e), None) => Err(format!("the list of domain registries: {e}")),
        }
    }

    /// `GET`, with a certificate that browsers accept, following a few redirects.
    async fn fetch(&self, url: &str) -> Result<(u16, Vec<u8>), String> {
        let mut url = collect::parse_url(url).ok_or("an address that cannot be used")?;
        for _ in 0..=MAX_REDIRECTS {
            let ask = Ask {
                https: true,
                host: url.host.clone(),
                port: url.port,
                path: url.path.clone(),
                body: Some("application/rdap+json, application/json"),
            };
            let public = Options { allow_private: false, ..self.opts.clone() };
            let addrs = collect::addresses(&self.net, &url.host, &public).await.map_err(|e| format!("{}: {e}", url.host))?;
            let r =
                collect::first_answer(&addrs, |a| self.net.get(ask.clone(), a)).await.map_err(|e| format!("{}: {}", url.host, e.why()))?;
            r.trust.clone().map_err(|e| format!("{}: {e}", url.host))?;
            if !(300..400).contains(&r.status) {
                return Ok((r.status, r.body));
            }
            url = r
                .location
                .as_deref()
                .and_then(|l| collect::resolve(&url, l))
                .filter(|u| u.https)
                .ok_or("a redirect that cannot be followed")?;
        }
        Err("too many redirects".into())
    }

    /// The registered domain a name belongs to, and what is known about it.
    ///
    /// Without a list of public suffixes: a registered domain is a zone of its own, so the
    /// zones above the name are asked about, the longest first.
    pub async fn of(&self, name: &str) -> Result<Option<(String, Answer)>, String> {
        let mut rest = name;
        loop {
            let Some((_, parent)) = rest.split_once('.') else { return Ok(None) };
            match self.net.dns(rest, Rtype::Soa).await {
                Dns::Records(_) => match self.domain(rest).await? {
                    Answer::NotFound => {}
                    found => return Ok(Some((rest.to_string(), found))),
                },
                Dns::NoData | Dns::NoName => {}
                Dns::Failed(why) => return Err(format!("DNS for {rest}: {why}")),
            }
            rest = parent;
        }
    }

    /// The domain someone could register to get this name that does not exist, when the
    /// registry confirms that it is free. Only directly under a top-level domain: elsewhere
    /// (`co.uk`, `herokuapp.com`) one cannot tell who hands out names.
    pub async fn free(&self, name: &str) -> Option<String> {
        if !self.opts.registry {
            return None;
        }
        let (rest, tld) = name.rsplit_once('.')?;
        let domain = format!("{}.{tld}", rest.rsplit('.').next()?);
        let is_gone = self.net.dns(&domain, Rtype::Soa).await == Dns::NoName;
        (is_gone && self.domain(&domain).await == Ok(Answer::NotFound)).then_some(domain)
    }
}

fn is_fresh(file: &Path) -> bool {
    let age = file.metadata().and_then(|m| m.modified()).ok().and_then(|t| SystemTime::now().duration_since(t).ok());
    age.is_some_and(|a| a < Duration::from_secs(CACHE_DAYS * 86_400))
}

/// IANA's list (RFC 9224): `"services": [[["com", "net"], ["https://.../"]], ...]`.
fn parse_servers(body: &[u8]) -> Result<Servers, String> {
    let json: Value = serde_json::from_slice(body).map_err(|e| format!("not readable: {e}"))?;
    let strings =
        |v: &Value| -> Vec<String> { v.as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_ascii_lowercase).collect() };
    let services = json["services"].as_array().ok_or("not a list of registries")?;
    Ok(services
        .iter()
        .map(|s| {
            (
                strings(&s[0]),
                s[1].as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .filter(|u| u.starts_with("https://"))
                    .map(str::to_string)
                    .collect(),
            )
        })
        .collect())
}

/// The server for a name: the longest ending in the list counts.
fn server(servers: &Servers, name: &str) -> Option<String> {
    let fits = |ending: &str| name.strip_suffix(ending).is_some_and(|r| r.ends_with('.'));
    let (_, urls) = servers
        .iter()
        .flat_map(|(endings, urls)| endings.iter().map(move |e| (e, urls)))
        .filter(|(e, _)| fits(e))
        .max_by_key(|(e, _)| e.len())?;
    let url = urls.first()?;
    Some(if url.ends_with('/') { url.clone() } else { format!("{url}/") })
}

fn parse(body: &[u8]) -> Result<Registration, String> {
    let json: Value = serde_json::from_slice(body).map_err(|e| format!("the domain registry's answer is not readable: {e}"))?;
    if json["objectClassName"] != "domain" {
        return Err("the domain registry's answer is not about a domain".into());
    }
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let text = |s: &str| s.chars().filter(|c| !c.is_control()).take(200).collect::<String>().trim().to_string();
    let expires = list(&json["events"])
        .iter()
        .find(|e| e["eventAction"] == "expiration")
        .and_then(|e| e["eventDate"].as_str()?.parse::<jiff::Timestamp>().ok())
        .map(|t| collect::rfc3339(t.as_second()));
    let registrar = list(&json["entities"])
        .iter()
        .find(|e| list(&e["roles"]).iter().any(|r| r == "registrar"))
        .and_then(|e| list(&e["vcardArray"][1]).iter().find(|f| f[0] == "fn").and_then(|f| f[3].as_str().map(text)))
        .filter(|n| !n.is_empty());
    // Those that come and go by themselves after each renewal say nothing.
    let passes = |s: &String| !s.is_empty() && s != "active" && s != "associated" && (!s.ends_with(" period") || s == "redemption period");
    let status = list(&json["status"]).iter().filter_map(Value::as_str).map(|s| text(s).to_ascii_lowercase()).filter(passes).collect();
    Ok(Registration { registrar, expires, status })
}

/// Records what the registry says about the name's domain.
pub async fn set_facts<N: Net>(registry: &Registry<N>, h: &mut Host, name: &str) {
    match registry.of(name).await {
        Err(why) => h.set("reg.domain", Fact::Unchecked(why)),
        Ok(None) => {}
        Ok(Some((domain, Answer::Found(r)))) => {
            h.set("reg.domain", Fact::one(domain));
            h.set("reg.registrar", Fact::values(r.registrar.into_iter().collect()));
            h.set("reg.expires", Fact::values(r.expires.into_iter().collect()));
            h.set("reg.status", Fact::values(r.status));
        }
        Ok(Some(_)) => {
            let ending = name.rsplit('.').next().unwrap_or(name);
            h.set("reg.domain", Fact::one(format!("the .{ending} registry publishes no data")));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_longest_ending_finds_the_server() {
        let list = br#"{"services":[[["uk"],["https://a.example/uk/"]],[["com","NET"],["http://b.example/","https://b.example/v1"]],[["plain.uk"],["https://c.example/"]],[["old"],["http://o.example/"]]]}"#;
        let s = parse_servers(list).unwrap();
        assert_eq!(server(&s, "x.co.uk").as_deref(), Some("https://a.example/uk/"));
        assert_eq!(server(&s, "x.plain.uk").as_deref(), Some("https://c.example/"));
        assert_eq!(server(&s, "x.net").as_deref(), Some("https://b.example/v1/"));
        assert_eq!(server(&s, "x.old"), None, "no https");
        assert_eq!(server(&s, "x.de"), None);
        assert_eq!(server(&s, "notuk"), None);
        assert!(parse_servers(b"<html>").is_err() && parse_servers(b"{}").is_err());
    }

    #[test]
    fn a_registration() {
        let r = parse(
            br#"{"objectClassName":"domain","ldhName":"X.ORG","status":["client transfer prohibited","auto renew period","Redemption Period","active"],
            "events":[{"eventAction":"registration","eventDate":"2020-01-01T00:00:00Z"},{"eventAction":"expiration","eventDate":"2027-01-01T02:00:00.5+02:00"}],
            "entities":[{"roles":["abuse"]},{"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Name\u0007 Shop Ltd"]]]}]}"#,
        )
        .unwrap();
        assert_eq!(r.registrar.as_deref(), Some("Name Shop Ltd"));
        assert_eq!(r.expires.as_deref(), Some("2027-01-01T00:00:00Z"));
        assert_eq!(r.status, ["client transfer prohibited", "redemption period"]);
        assert_eq!(parse(br#"{"objectClassName":"domain"}"#).unwrap(), Registration::default());
        assert!(parse(br#"{"errorCode":200}"#).is_err());
    }
}
