//! The real registries and a real MTA-STS policy, not run by default:
//! `cargo test --test live -- --ignored`. Asks a handful of questions.

use domaindrift::collect::Options;
use domaindrift::live::Live;
use domaindrift::mail;
use domaindrift::net::{Ask, Dns, Net, Rtype};
use domaindrift::registry::{Answer, Registry};

#[tokio::test]
#[ignore = "goes online"]
async fn registries() {
    let net = Live::new(None).unwrap();
    let registry = Registry::new(&net, &Options::default());
    for (name, domain) in [
        ("www.example.com", "example.com"),
        ("iana.org", "iana.org"),
        ("www.nominet.org.uk", "nominet.org.uk"),
        ("www.kindware.dev", "kindware.dev"),
        ("sidn.nl", "sidn.nl"),
    ] {
        match registry.of(name).await {
            Ok(Some((d, Answer::Found(r)))) => {
                println!("{name}: {d} {r:?}");
                assert_eq!(d, domain);
                assert!(r.registrar.is_some());
            }
            other => panic!("{name}: {other:?}"),
        }
    }
    assert!(matches!(registry.of("www.denic.de").await, Ok(Some((_, Answer::NoServer)))));
    assert_eq!(registry.free("a.kindware-test-name-nobody-has.com").await.as_deref(), Some("kindware-test-name-nobody-has.com"));
    assert_eq!(registry.free("a.example.com").await, None);
}

#[tokio::test]
#[ignore = "goes online"]
async fn an_mta_sts_policy() {
    let net = Live::new(None).unwrap();
    let host = "mta-sts.gmail.com";
    let Dns::Records(addresses) = net.dns(host, Rtype::A).await else { panic!("no address") };
    let ask = Ask { https: true, host: host.into(), port: 443, path: "/.well-known/mta-sts.txt".into(), body: Some("text/plain") };
    let r = net.get(ask, addresses[0].parse().unwrap()).await.unwrap();
    assert_eq!((r.status, &r.trust), (200, &Ok(())));
    let policy = mail::parse_sts(std::str::from_utf8(&r.body).unwrap()).unwrap();
    let Dns::Records(mx) = net.dns("gmail.com", Rtype::Mx).await else { panic!("no MX") };
    assert!(mx.iter().all(|m| policy.allows(m.split_whitespace().last().unwrap())), "{policy:?} {mx:?}");
}
