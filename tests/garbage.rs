//! What servers send is not to be trusted: broken input may give an error, never a crash.

use domaindrift::{checks, collect, headers, live, mail, model};

const SEEDS: [&str; 12] = [
    "v=spf1 include:a.example ip4:1.2.3.4/33 redirect=b.example a:%{i}.x mx/24//64 -all",
    "v=DMARC1; p=reject; sp=quarantine; psd=y; t=y; rua=mailto:a@x.org",
    "version: STSv1\r\nmode: enforce\r\nmx: *.x.org\r\nmax_age: 86400\r\n",
    "HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 301 Moved\r\nLocation: //x.org:99/a?b#c\r\n\r\n",
    "HTTP/1.1 200 OK\r\nSet-Cookie: a=b; Secure\r\nStrict-Transport-Security: max-age=1\r\nContent-Length: 4\r\n\r\nabcd",
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    "https://bücher.example:8443/a?b#c",
    "[::1]:80",
    "v=DKIM1; k=rsa; p=MIGfMA0",
    "max-age=\"31536000\"; includeSubDomains",
    "2027-01-01T00:00:00Z",
    "C=US, O=Let's Encrypt, CN=R11",
];
const PIECES: [&str; 16] =
    ["ü", "é", "日", "\0", ";", "=", ":", ".", "%", "\r\n", "\r\n\r\n", "v=", "*.", " ", "99999999999999999999", "HTTP/"];

fn feed(bytes: &[u8]) {
    let _ = live::parse_head(bytes);
    let text = String::from_utf8_lossy(bytes);
    let _ = (mail::is_spf(&text), mail::is_dmarc(&text), mail::parse_spf(&text));
    let d = mail::parse_dmarc(&text);
    let _ = (d.policy(true), d.policy(false), mail::parse_sts(&text), headers::hsts_is_on(&text));
    let _ = mail::covering(&[(text.to_string(), text.to_string()), ("x".into(), text.to_string())]);
    if let Ok(name) = model::name_from(&text) {
        assert_eq!(model::name_from(&name).as_deref(), Ok(name.as_str()), "a name stays the same");
    }
    let url = collect::parse_url("https://x.org/a").unwrap();
    let _ = (collect::parse_url(&text), collect::resolve(&url, &text), collect::dkim_summary(&text));
    // Reports may be judged again from a baseline that someone edited.
    let mut h = model::Host::new("x.org");
    for key in
        ["dns.MX", "dns.MX hosts", "dns.NS hosts", "mail.SPF", "mail.SPF problems", "mail.DMARC", "mail.DMARC above", "mail.MTA-STS policy"]
    {
        h.set(key, model::Fact::one(text.to_string()));
    }
    for key in
        ["tls.valid from", "tls.valid until", "tls.trust", "web.HSTS", "web.CSP", "web.cookies", "reg.domain", "reg.expires", "reg.status"]
    {
        h.set(key, model::Fact::one(text.to_string()));
    }
    let _ = checks::check(&h, 1_800_000_000);
}

#[test]
fn broken_input_is_no_crash() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % below as u64) as usize
    };
    for _ in 0..40_000 {
        let mut b = SEEDS[random(SEEDS.len())].as_bytes().to_vec();
        for _ in 0..=random(5) {
            let at = random(b.len() + 1);
            match random(4) {
                0 => b.truncate(at),
                1 => drop(b.splice(at..at, PIECES[random(PIECES.len())].bytes())),
                2 if at < b.len() => b[at] = random(256) as u8,
                _ => {
                    let end = at + random(b.len() - at + 1);
                    b.drain(at..end);
                }
            }
        }
        feed(&b);
    }
}
