//! What domaindrift asks the network, behind one trait: the real answers come from
//! `live::Live`, the tests' from made-up tables.

use std::future::Future;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Rtype {
    A,
    Aaaa,
    Cname,
    Mx,
    Ns,
    Txt,
    Caa,
    Ds,
    Soa,
}

impl Rtype {
    pub fn label(self) -> &'static str {
        match self {
            Rtype::A => "A",
            Rtype::Aaaa => "AAAA",
            Rtype::Cname => "CNAME",
            Rtype::Mx => "MX",
            Rtype::Ns => "NS",
            Rtype::Txt => "TXT",
            Rtype::Caa => "CAA",
            Rtype::Ds => "DS",
            Rtype::Soa => "SOA",
        }
    }
}

/// A DNS answer. Values are already normalized: names lower-case without the final dot, TXT
/// strings joined as receivers join them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dns {
    Records(Vec<String>),
    /// The name exists but has no record of this type.
    NoData,
    /// NXDOMAIN: the name does not exist at all.
    NoName,
    /// Timeout, SERVFAIL, refused: nothing is known.
    Failed(String),
}

/// The server's certificate as seen in a TLS handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cert {
    /// SHA-256 of the certificate, hex.
    pub fingerprint: String,
    pub subject: String,
    pub issuer: String,
    /// DNS names and addresses it is valid for, sorted.
    pub names: Vec<String>,
    /// Key type and SHA-256 of the public key (SubjectPublicKeyInfo).
    pub key: String,
    pub not_before: i64,
    pub not_after: i64,
    /// Ok, or why browsers would refuse it (checked against Mozilla's roots).
    pub trust: Result<(), String>,
    pub protocol: String,
}

/// A cookie a server sets: its name and flags, never its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cookie {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
}

impl Cookie {
    /// How it is stored and shown: `name: Secure; HttpOnly; SameSite=Lax`, or `name: no flags`.
    pub fn show(&self) -> String {
        let mut flags: Vec<String> = Vec::new();
        if self.secure {
            flags.push("Secure".into());
        }
        if self.http_only {
            flags.push("HttpOnly".into());
        }
        if let Some(s) = &self.same_site {
            flags.push(format!("SameSite={s}"));
        }
        if flags.is_empty() { format!("{}: no flags", self.name) } else { format!("{}: {}", self.name, flags.join("; ")) }
    }
}

/// The response headers that say how a browser should treat the page. Each is the value as
/// sent (cleaned of control characters and cut at `MAX_VALUE`), or None when it was not sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Security {
    /// Every Content-Security-Policy header, joined with ", " (browsers enforce them all).
    pub csp: Option<String>,
    pub frame_options: Option<String>,
    pub content_type_options: Option<String>,
    pub referrer_policy: Option<String>,
    pub permissions_policy: Option<String>,
    pub server: Option<String>,
    pub powered_by: Option<String>,
    pub cookies: Vec<Cookie>,
}

/// The longest header value kept. A policy that is cut would be judged wrongly, and real ones
/// have several thousand characters.
pub const MAX_VALUE: usize = 16 * 1024;

/// An HTTP answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub location: Option<String>,
    pub hsts: Option<String>,
    pub security: Security,
    /// Whether browsers accept the server's certificate; always fine for plain http.
    pub trust: Result<(), String>,
    /// Empty unless it was asked for.
    pub body: Vec<u8>,
}

/// `GET path` from a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
    /// Also read the body, asking for this type. Otherwise only the headers are read.
    pub body: Option<&'static str>,
}

/// Why there was no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Miss {
    /// The computer is there and nothing listens on the port: a fact, not a failure.
    Refused(String),
    TimedOut(String),
    Failed(String),
}

impl Miss {
    pub fn why(&self) -> &str {
        match self {
            Miss::Refused(w) | Miss::TimedOut(w) | Miss::Failed(w) => w,
        }
    }
}

pub trait Net: Clone + Send + Sync + 'static {
    fn dns(&self, name: &str, t: Rtype) -> impl Future<Output = Dns> + Send;
    /// A TLS handshake with `host` at `addr`, port 443.
    fn cert(&self, host: &str, addr: IpAddr) -> impl Future<Output = Result<Cert, Miss>> + Send;
    fn get(&self, ask: Ask, addr: IpAddr) -> impl Future<Output = Result<Response, Miss>> + Send;
}

/// Why an address is not one to connect to without `--allow-private`, if it is not.
pub fn not_public(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            if v.is_loopback() {
                Some("loopback")
            } else if v.is_private() {
                Some("private network")
            } else if v.is_link_local() {
                Some("link-local (cloud metadata lives here)")
            } else if o[0] == 100 && (o[1] & 0xc0) == 64 {
                Some("carrier-grade NAT")
            } else if v.is_unspecified() || o[0] == 0 {
                Some("unspecified")
            } else if v.is_multicast() || v.is_broadcast() || o[0] >= 240 {
                Some("multicast or reserved")
            } else if v.is_documentation() || (o[0] == 198 && (o[1] & 0xfe) == 18) {
                Some("documentation or benchmark range")
            } else if o[0] == 192 && o[1] == 0 && o[2] == 0 {
                Some("IETF protocol range")
            } else {
                None
            }
        }
        IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() {
                return not_public(IpAddr::V4(v4));
            }
            let s = v.segments();
            if v.is_loopback() {
                Some("loopback")
            } else if v.is_unspecified() {
                Some("unspecified")
            } else if (s[0] & 0xfe00) == 0xfc00 {
                Some("private network (unique local)")
            } else if (s[0] & 0xffc0) == 0xfe80 {
                Some("link-local")
            } else if v.is_multicast() {
                Some("multicast")
            } else if s[0] == 0x2001 && s[1] == 0x0db8 {
                Some("documentation range")
            } else if s[0] == 0x0064 && s[1] == 0xff9b {
                Some("NAT64 (may reach private IPv4)")
            } else if s[0] == 0x2002 {
                Some("6to4 (may reach private IPv4)")
            } else {
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses() {
        for bad in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "198.18.0.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
            "2001:db8::1",
            "64:ff9b::a00:1",
            "2002:a00:1::",
        ] {
            assert!(not_public(bad.parse().unwrap()).is_some(), "{bad}");
        }
        for good in ["1.1.1.1", "93.184.215.14", "100.128.0.1", "2606:4700::1111", "::ffff:8.8.8.8"] {
            assert_eq!(not_public(good.parse().unwrap()), None, "{good}");
        }
    }
}
