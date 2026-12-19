//! The real network: DNS through hickory (the system's resolver, or one given), TLS through
//! rustls with Mozilla's roots (the same verdict on every computer), and a minimal HTTP/1.1
//! GET that reads only the response headers.

use crate::collect::hex;
use crate::net::{Cert, Cookie, Dns, MAX_VALUE, Net, Response, Rtype, Security};
use hickory_resolver::config::{NameServerConfig, ResolveHosts, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::{Resolver, TokioResolver};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Time allowed for a TCP connection plus TLS handshake, and again for the response headers.
pub const TIMEOUT: Duration = Duration::from_secs(10);
/// The most bytes of response headers read.
pub const MAX_HEADERS: usize = 32 * 1024;

#[derive(Clone)]
pub struct Live {
    resolver: Arc<TokioResolver>,
    /// The same, asking for answers up to 4096 bytes over UDP. Tried only when a query fails,
    /// for networks where large answers come back truncated and DNS over TCP is blocked.
    big: Arc<TokioResolver>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    roots: Arc<rustls::RootCertStore>,
}

impl Live {
    /// With the system's DNS resolver, or `server` when given.
    pub fn new(server: Option<IpAddr>) -> Result<Live, String> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Ok(Live {
            resolver: Arc::new(resolver(server, None)?),
            big: Arc::new(resolver(server, Some(4096))?),
            // ring rather than aws-lc-rs: no C toolchain for the Linux and ARM builds. Its
            // missing post-quantum key exchange does not matter to a read-only check.
            #[allow(deprecated)]
            provider: Arc::new(rustls::crypto::ring::default_provider()),
            roots: Arc::new(roots),
        })
    }

    fn tls_config(&self) -> Result<(Arc<rustls::ClientConfig>, Arc<Recorder>), String> {
        let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
            self.roots.clone(),
            self.provider.clone(),
        )
        .build()
        .map_err(|e| e.to_string())?;
        let rec = Arc::new(Recorder {
            inner,
            result: Mutex::new(None),
        });
        let cfg = rustls::ClientConfig::builder_with_provider(self.provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(rec.clone())
            .with_no_client_auth();
        Ok((Arc::new(cfg), rec))
    }

    async fn handshake(
        &self,
        host: &str,
        addr: IpAddr,
        port: u16,
    ) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, Arc<Recorder>), String> {
        let (cfg, rec) = self.tls_config()?;
        let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
        let tcp = connect(addr, port).await?;
        let tls = tokio::time::timeout(
            TIMEOUT,
            tokio_rustls::TlsConnector::from(cfg).connect(name, tcp),
        )
        .await
        .map_err(|_| format!("TLS handshake with {addr} timed out"))?
        .map_err(|e| format!("TLS handshake with {addr} failed: {e}"))?;
        Ok((tls, rec))
    }
}

/// A resolver with the usual 1232-byte EDNS answers (falling back to TCP when truncated), or
/// with `payload` bytes.
fn resolver(server: Option<IpAddr>, payload: Option<u16>) -> Result<TokioResolver, String> {
    let mut builder = match server {
        Some(ip) => Resolver::builder_with_config(
            ResolverConfig::from_parts(None, vec![], vec![NameServerConfig::udp_and_tcp(ip)]),
            TokioRuntimeProvider::default(),
        ),
        None => TokioResolver::builder_tokio().map_err(|e| {
            format!("cannot read this computer's DNS settings ({e}); use --resolver IP")
        })?,
    };
    let o = builder.options_mut();
    o.timeout = Duration::from_secs(5);
    o.attempts = 2;
    o.use_hosts_file = ResolveHosts::Never;
    o.ndots = 0;
    if let Some(p) = payload {
        o.edns_payload_len = p;
    }
    builder
        .build()
        .map_err(|e| format!("cannot set up DNS: {e}"))
}

async fn connect(addr: IpAddr, port: u16) -> Result<TcpStream, String> {
    match tokio::time::timeout(TIMEOUT, TcpStream::connect(SocketAddr::new(addr, port))).await {
        Err(_) => Err(format!("connecting to {addr} port {port} timed out")),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
            Err(format!("connection refused by {addr} port {port}"))
        }
        Ok(Err(e)) => Err(format!("cannot connect to {addr} port {port}: {e}")),
        Ok(Ok(s)) => Ok(s),
    }
}

/// Records whether the certificate would be trusted, but lets the handshake finish so the
/// certificate can be read either way. Handshake signatures are still checked.
#[derive(Debug)]
struct Recorder {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    result: Mutex<Option<Result<(), String>>>,
}

fn trust_error(e: &rustls::Error) -> String {
    match e {
        rustls::Error::InvalidCertificate(c) => match c {
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
                "the certificate expired".into()
            }
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                "the certificate is not valid yet".into()
            }
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                "the certificate is not for this name".into()
            }
            CertificateError::UnknownIssuer => {
                "it is not signed by a public authority, or the server does not send its intermediate certificate".into()
            }
            CertificateError::Revoked => "the certificate was revoked".into(),
            CertificateError::BadSignature => "its signature does not match".into(),
            other => format!("{other:?}"),
        },
        other => other.to_string(),
    }
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let r = self
            .inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
            .map(|_| ())
            .map_err(|e| trust_error(&e));
        *self.result.lock().unwrap() = Some(r);
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Name-like values: lower-case without the final dot.
fn name(n: &impl std::fmt::Display) -> String {
    n.to_string().trim_end_matches('.').to_ascii_lowercase()
}

fn rdata(r: &RData) -> Option<String> {
    Some(match r {
        RData::A(a) => a.to_string(),
        RData::AAAA(a) => a.to_string(),
        RData::CNAME(c) => name(&c.0),
        RData::NS(n) => name(&n.0),
        RData::MX(m) => format!(
            "{} {}",
            m.preference,
            if m.exchange.is_root() {
                ".".to_string()
            } else {
                name(&m.exchange)
            }
        ),
        RData::TXT(t) => t.to_string(),
        RData::CAA(c) => c.to_string(),
        RData::SOA(s) => format!("primary {}, contact {}", name(&s.mname), name(&s.rname)),
        RData::Unknown { code, rdata } if *code == RecordType::DS => {
            let b = &rdata.anything;
            if b.len() < 4 {
                return None;
            }
            format!(
                "{} {} {} {}",
                u16::from_be_bytes([b[0], b[1]]),
                b[2],
                b[3],
                hex(&b[4..]).to_uppercase()
            )
        }
        _ => return None,
    })
}

fn rtype(t: Rtype) -> RecordType {
    match t {
        Rtype::A => RecordType::A,
        Rtype::Aaaa => RecordType::AAAA,
        Rtype::Cname => RecordType::CNAME,
        Rtype::Mx => RecordType::MX,
        Rtype::Ns => RecordType::NS,
        Rtype::Txt => RecordType::TXT,
        Rtype::Caa => RecordType::CAA,
        Rtype::Ds => RecordType::DS,
        Rtype::Soa => RecordType::SOA,
    }
}

fn dns_error(e: &NetError) -> Dns {
    match e {
        NetError::Dns(DnsError::NoRecordsFound(n)) => {
            if n.response_code == ResponseCode::NXDomain {
                Dns::NoName
            } else {
                Dns::NoData
            }
        }
        NetError::Dns(DnsError::ResponseCode(ResponseCode::NXDomain)) => Dns::NoName,
        NetError::Dns(DnsError::ResponseCode(c)) => Dns::Failed(format!("the server answered {c}")),
        NetError::Timeout => Dns::Failed("timed out".into()),
        other => Dns::Failed(other.to_string()),
    }
}

/// Reads response headers: status, Location and Strict-Transport-Security.
async fn read_head<S: AsyncRead + AsyncWrite + Unpin>(
    mut s: S,
    host: &str,
    port: u16,
    https: bool,
    path: &str,
) -> Result<Response, String> {
    let default = if https { 443 } else { 80 };
    let host_header = if port == default {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: domaindrift/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    let io = async {
        s.write_all(req.as_bytes()).await?;
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        loop {
            let n = s.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= MAX_HEADERS {
                break;
            }
        }
        Ok::<_, std::io::Error>(buf)
    };
    let buf = tokio::time::timeout(TIMEOUT, io)
        .await
        .map_err(|_| "no answer within 10 s".to_string())?
        .map_err(|e| format!("reading the answer: {e}"))?;
    parse_head(&buf)
}

pub fn parse_head(buf: &[u8]) -> Result<Response, String> {
    let end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len().min(MAX_HEADERS));
    let text = String::from_utf8_lossy(&buf[..end]);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    let (Some(proto), Some(code)) = (parts.next(), parts.next()) else {
        return Err("not an HTTP answer".into());
    };
    if !proto.starts_with("HTTP/") {
        return Err("not an HTTP answer".into());
    }
    let status = code
        .parse::<u16>()
        .ok()
        .filter(|c| (100..600).contains(c))
        .ok_or("not an HTTP answer")?;
    let mut r = Response {
        status,
        location: None,
        hsts: None,
        security: Security::default(),
    };
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let v = v.trim().to_string();
            let s = &mut r.security;
            match k.trim().to_ascii_lowercase().as_str() {
                "location" if r.location.is_none() => r.location = Some(v),
                "strict-transport-security" if r.hsts.is_none() => r.hsts = Some(v),
                "content-security-policy" => {
                    let v = clean(&v);
                    s.csp = Some(match s.csp.take() {
                        Some(old) => clean(&format!("{old}, {v}")),
                        None => v,
                    });
                }
                "x-frame-options" if s.frame_options.is_none() => s.frame_options = Some(clean(&v)),
                "x-content-type-options" if s.content_type_options.is_none() => {
                    s.content_type_options = Some(clean(&v))
                }
                "referrer-policy" if s.referrer_policy.is_none() => {
                    s.referrer_policy = Some(clean(&v))
                }
                "permissions-policy" if s.permissions_policy.is_none() => {
                    s.permissions_policy = Some(clean(&v))
                }
                "server" if s.server.is_none() => s.server = Some(clean(&v)),
                "x-powered-by" if s.powered_by.is_none() => s.powered_by = Some(clean(&v)),
                "set-cookie" if s.cookies.len() < MAX_COOKIES => {
                    if let Some(c) = parse_cookie(&v) {
                        s.cookies.push(c);
                    }
                }
                _ => {}
            }
        }
    }
    Ok(r)
}

/// Cookies read from one response.
const MAX_COOKIES: usize = 32;

/// A header value without control characters, cut at `MAX_VALUE` characters.
fn clean(v: &str) -> String {
    v.chars()
        .filter(|c| !c.is_control())
        .take(MAX_VALUE)
        .collect()
}

/// The name and flags of a `Set-Cookie` value. The value of the cookie is dropped here, so it
/// can never reach a baseline, a report or the screen.
pub fn parse_cookie(v: &str) -> Option<Cookie> {
    let mut parts = v.split(';');
    let (name, _value) = parts.next()?.split_once('=')?;
    let name: String = name
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    if name.is_empty() {
        return None;
    }
    let mut c = Cookie {
        name,
        secure: false,
        http_only: false,
        same_site: None,
    };
    for a in parts {
        let a = a.trim();
        let (k, val) = a.split_once('=').unwrap_or((a, ""));
        match k.trim().to_ascii_lowercase().as_str() {
            "secure" => c.secure = true,
            "httponly" => c.http_only = true,
            "samesite" => {
                let v = val.trim().to_ascii_lowercase();
                c.same_site = match v.as_str() {
                    "strict" => Some("Strict".into()),
                    "lax" => Some("Lax".into()),
                    "none" => Some("None".into()),
                    _ => None,
                };
            }
            _ => {}
        }
    }
    Some(c)
}

/// Facts of a certificate: fingerprint, names, issuer, key, validity.
pub fn describe(der: &[u8]) -> Result<Cert, String> {
    use x509_parser::prelude::*;
    let (_, c) =
        X509Certificate::from_der(der).map_err(|e| format!("unreadable certificate: {e}"))?;
    let mut names = Vec::new();
    if let Ok(Some(san)) = c.subject_alternative_name() {
        for n in &san.value.general_names {
            match n {
                GeneralName::DNSName(d) => names.push(d.to_ascii_lowercase()),
                GeneralName::IPAddress(b) if b.len() == 4 => {
                    names.push(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string())
                }
                GeneralName::IPAddress(b) if b.len() == 16 => {
                    let a: [u8; 16] = (*b).try_into().unwrap_or([0; 16]);
                    names.push(std::net::Ipv6Addr::from(a).to_string())
                }
                _ => {}
            }
        }
    }
    names.sort();
    names.dedup();
    let spki = c.public_key();
    let kind = match spki.parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(r)) => format!("RSA {}", r.key_size()),
        Ok(x509_parser::public_key::PublicKey::EC(e)) => format!("EC {}", e.key_size()),
        _ => "key".to_string(),
    };
    let key = format!("{kind} sha256:{}", &hex(&Sha256::digest(spki.raw))[..32]);
    Ok(Cert {
        fingerprint: hex(&Sha256::digest(der)),
        subject: c.subject().to_string(),
        issuer: c.issuer().to_string(),
        names,
        key,
        not_before: c.validity().not_before.timestamp(),
        not_after: c.validity().not_after.timestamp(),
        trust: Ok(()),
        protocol: String::new(),
    })
}

impl Net for Live {
    async fn dns(&self, name: &str, t: Rtype) -> Dns {
        let fqdn = format!("{name}.");
        let first = self.resolver.lookup(fqdn.as_str(), rtype(t)).await;
        let answer = match first {
            Err(ref e) if matches!(dns_error(e), Dns::Failed(_)) => {
                match self.big.lookup(fqdn.as_str(), rtype(t)).await {
                    Ok(l) => Ok(l),
                    Err(e2) if !matches!(dns_error(&e2), Dns::Failed(_)) => Err(e2),
                    Err(_) => first,
                }
            }
            other => other,
        };
        match answer {
            Ok(l) => {
                let want = rtype(t);
                let mut v: Vec<String> = l
                    .answers()
                    .iter()
                    .filter(|r| r.record_type() == want)
                    .filter_map(|r| rdata(&r.data))
                    .collect();
                v.sort();
                v.dedup();
                if v.is_empty() {
                    Dns::NoData
                } else {
                    Dns::Records(v)
                }
            }
            Err(e) => dns_error(&e),
        }
    }

    async fn cert(&self, host: &str, addr: IpAddr) -> Result<Cert, String> {
        let (tls, rec) = self.handshake(host, addr, 443).await?;
        let (_, conn) = tls.get_ref();
        let chain = conn
            .peer_certificates()
            .ok_or("the server sent no certificate")?;
        let leaf = chain.first().ok_or("the server sent no certificate")?;
        let mut c = describe(leaf.as_ref())?;
        c.trust = rec
            .result
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(Err("not checked".into()));
        c.protocol = match conn.protocol_version() {
            Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3".into(),
            Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2".into(),
            Some(p) => format!("{p:?}"),
            None => "unknown".into(),
        };
        Ok(c)
    }

    async fn get(
        &self,
        https: bool,
        host: &str,
        port: u16,
        path: &str,
        addr: IpAddr,
    ) -> Result<Response, String> {
        if https {
            let (tls, _) = self.handshake(host, addr, port).await?;
            read_head(tls, host, port, true, path).await
        } else {
            let tcp = connect(addr, port).await?;
            read_head(tcp, host, port, false, path).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_errors() {
        use hickory_resolver::net::NoRecords;
        use hickory_resolver::proto::op::Query;
        use hickory_resolver::proto::rr::Name;
        let q = Query::query(Name::from_ascii("x.org.").unwrap(), RecordType::A);
        let no = |rc| NetError::Dns(DnsError::NoRecordsFound(NoRecords::new(q.clone(), rc)));
        assert_eq!(dns_error(&no(ResponseCode::NXDomain)), Dns::NoName);
        assert_eq!(dns_error(&no(ResponseCode::NoError)), Dns::NoData);
        assert!(matches!(
            dns_error(&NetError::Dns(DnsError::ResponseCode(
                ResponseCode::ServFail
            ))),
            Dns::Failed(_)
        ));
        assert_eq!(
            dns_error(&NetError::Timeout),
            Dns::Failed("timed out".into())
        );
    }

    #[test]
    fn response_heads() {
        let r = parse_head(
            b"HTTP/1.1 301 Moved Permanently\r\nLOCATION: https://x.org/\r\nStrict-Transport-Security: max-age=63072000\r\n\r\nbody",
        )
        .unwrap();
        assert_eq!(r.status, 301);
        assert_eq!(r.location.as_deref(), Some("https://x.org/"));
        assert_eq!(r.hsts.as_deref(), Some("max-age=63072000"));
        assert!(parse_head(b"SSH-2.0-OpenSSH_9.6\r\n").is_err());
        assert!(parse_head(b"HTTP/1.1 999 x\r\n\r\n").is_err());
        assert_eq!(parse_head(b"HTTP/1.0 200 OK\r\n").unwrap().status, 200);
    }

    #[test]
    fn security_headers_and_cookies() {
        let r = parse_head(
            b"HTTP/1.1 200 OK\r\nContent-Security-Policy: default-src 'self'\r\nCONTENT-SECURITY-POLICY: img-src *\r\nX-Frame-Options: DENY\r\nX-Frame-Options: SAMEORIGIN\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nPermissions-Policy: camera=()\r\nServer: nginx/1.18.0\r\nX-Powered-By: PHP/7.4.3\r\nSet-Cookie: sid=SECRETVALUE; Path=/; Secure; HttpOnly; SameSite=Lax\r\nset-cookie: t=1\r\n\r\nbody",
        )
        .unwrap();
        let s = r.security;
        assert_eq!(s.csp.as_deref(), Some("default-src 'self', img-src *"));
        assert_eq!(
            s.frame_options.as_deref(),
            Some("DENY"),
            "the first one counts"
        );
        assert_eq!(s.content_type_options.as_deref(), Some("nosniff"));
        assert_eq!(s.referrer_policy.as_deref(), Some("no-referrer"));
        assert_eq!(s.permissions_policy.as_deref(), Some("camera=()"));
        assert_eq!(s.server.as_deref(), Some("nginx/1.18.0"));
        assert_eq!(s.powered_by.as_deref(), Some("PHP/7.4.3"));
        let shown: Vec<String> = s.cookies.iter().map(Cookie::show).collect();
        assert_eq!(
            shown,
            ["sid: Secure; HttpOnly; SameSite=Lax", "t: no flags"]
        );
        assert!(
            !format!("{s:?}").contains("SECRETVALUE"),
            "a cookie's value is dropped while parsing"
        );
        // nothing sent: nothing recorded
        let r = parse_head(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        assert_eq!(r.security, Security::default());
    }

    #[test]
    fn cookies_flags_in_any_case_and_odd_input() {
        let c = parse_cookie("A=b; SECURE; httponly; SameSite=STRICT; Max-Age=5").unwrap();
        assert_eq!(c.show(), "A: Secure; HttpOnly; SameSite=Strict");
        assert_eq!(parse_cookie("A=b; SameSite=bogus").unwrap().same_site, None);
        assert_eq!(
            parse_cookie("A=b; SameSite=None; Secure").unwrap().show(),
            "A: Secure; SameSite=None"
        );
        assert_eq!(parse_cookie("no-equals-sign"), None);
        assert_eq!(parse_cookie("=value"), None);
        assert_eq!(parse_cookie(""), None);
    }

    #[test]
    fn header_values_are_cleaned_and_cut() {
        let long = "a".repeat(5000);
        let raw = format!(
            "HTTP/1.1 200 OK\r\nServer: ng\x1b[31minx\x07\r\nContent-Security-Policy: {long}\r\n\r\n"
        );
        let r = parse_head(raw.as_bytes()).unwrap();
        assert_eq!(r.security.server.as_deref(), Some("ng[31minx"));
        assert_eq!(r.security.csp.unwrap().chars().count(), MAX_VALUE);
        // at most MAX_COOKIES cookies are read
        let mut raw = String::from("HTTP/1.1 200 OK\r\n");
        for i in 0..100 {
            raw.push_str(&format!("Set-Cookie: c{i}=1\r\n"));
        }
        raw.push_str("\r\n");
        assert_eq!(
            parse_head(raw.as_bytes()).unwrap().security.cookies.len(),
            MAX_COOKIES
        );
    }

    #[test]
    fn certificate_facts() {
        let mut params =
            rcgen::CertificateParams::new(vec!["Www.X.org".into(), "x.org".into()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "Test");
        params.not_after = rcgen::date_time_ymd(2030, 1, 2);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let c = describe(cert.der()).unwrap();
        assert_eq!(c.names, ["www.x.org", "x.org"]);
        assert!(c.issuer.contains("O=Test"), "{}", c.issuer);
        assert!(
            c.key.starts_with("EC ") && c.key.contains(" sha256:"),
            "{}",
            c.key
        );
        assert_eq!(crate::collect::rfc3339(c.not_after), "2030-01-02T00:00:00Z");
        assert_eq!(c.fingerprint.len(), 64);
        assert!(describe(b"nonsense").is_err());
    }
}
