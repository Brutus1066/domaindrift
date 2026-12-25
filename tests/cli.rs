//! End-to-end: the real binary, offline only (the demo, reports, errors found before any
//! network use, and the baseline file).

use std::path::Path;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_domaindrift"))
        .args(args)
        .env("NO_COLOR", "1")
        .env("DOMAINDRIFT_DATA", std::env::temp_dir().join("domaindrift-cli-test-unused"))
        .output()
        .unwrap()
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

#[test]
fn demo_text() {
    let o = run(&["demo"]);
    let t = text(&o);
    assert_eq!(code(&o), 1, "{t}");
    for want in [
        "example.com",
        "+ NEW     DNS MX ",
        "renewed Certificate",
        "~ CHANGED Mail DMARC",
        "Points to example-shop.storefront-host.example, which does not exist",
        "~ CHANGED Web CSP",
        "[!!] 7 CHANGES",
        "If they are yours: domaindrift accept",
    ] {
        assert!(t.contains(want), "{want} missing:\n{t}");
    }
    assert!(!t.contains('\x1b'), "NO_COLOR is respected");
}

#[test]
fn demo_json_and_reports() {
    let o = run(&["demo", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["tool"], "domaindrift");
    assert_eq!(v["hosts"][0]["name"], "example.com");
    assert!(v["hosts"][1]["changes"][0]["kind"] == "changed");
    let d = tempfile::tempdir().unwrap();
    let md = d.path().join("r.md");
    let js = d.path().join("r.json");
    assert_eq!(code(&run(&["demo", "--report", md.to_str().unwrap()])), 1);
    assert_eq!(code(&run(&["demo", "--report", js.to_str().unwrap(), "--fail-on", "never"])), 3, "changes, but no finding is asked for");
    let m = std::fs::read_to_string(&md).unwrap();
    assert!(m.starts_with("# DomainDrift report"), "{m}");
    assert!(m.contains("| + NEW | DNS MX | 20 mx.mail-relay.example.net |"), "{m}");
    let j: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&js).unwrap()).unwrap();
    assert_eq!(j["schema"], 1);
    let bad = run(&["demo", "--report", d.path().join("r.txt").to_str().unwrap()]);
    assert_eq!(code(&bad), 2);
    assert!(text(&bad).contains(".md or .json"));
}

#[test]
fn errors_before_any_network_use() {
    let d = tempfile::tempdir().unwrap();
    let base = d.path().join("b.json");
    let b = base.to_str().unwrap();
    let o = run(&["check", "--baseline", b]);
    assert_eq!(code(&o), 2);
    assert!(text(&o).contains("give the names to check"), "{}", text(&o));
    let o = run(&["check", "1.2.3.4", "--baseline", b]);
    assert_eq!(code(&o), 2);
    assert!(text(&o).contains("is an address"));
    let o = run(&["bad name", "--baseline", b]);
    assert_eq!(code(&o), 2);
    let cfg = d.path().join("c.toml");
    std::fs::write(&cfg, "names = [\"x.org\"]\nnmaes = []\n").unwrap();
    let o = run(&["check", "--config", cfg.to_str().unwrap(), "--baseline", b]);
    assert_eq!(code(&o), 2);
    assert!(text(&o).contains("nmaes"), "{}", text(&o));
    let o = run(&["check", "x.org", "--dkim", "bad selector", "--baseline", b]);
    assert_eq!(code(&o), 2);
    let o = run(&["check", "x.org", "--ignore", "server", "--baseline", b]);
    assert_eq!(code(&o), 2);
    assert!(text(&o).contains("not something to ignore"), "{}", text(&o));
    std::fs::write(&base, "{ damaged").unwrap();
    let o = run(&["check", "x.org", "--baseline", b]);
    assert_eq!(code(&o), 2);
    assert!(text(&o).contains("damaged"), "{}", text(&o));
}

fn write_baseline(p: &Path, names: &[&str]) {
    let hosts: Vec<serde_json::Value> =
        names.iter().map(|n| serde_json::json!({"name": n, "facts": {"dns.name": {"values": ["exists"]}}})).collect();
    let s = serde_json::json!({
        "schema": 1, "tool": "domaindrift", "version": "0.1.0",
        "collected_at": "2026-12-13T00:00:00Z", "hosts": hosts
    });
    std::fs::write(p, s.to_string()).unwrap();
}

#[test]
fn forget_names() {
    let d = tempfile::tempdir().unwrap();
    let base = d.path().join("b.json");
    let b = base.to_str().unwrap();
    write_baseline(&base, &["a.org", "b.org"]);
    let o = run(&["forget", "A.org.", "--baseline", b]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let left: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&base).unwrap()).unwrap();
    assert_eq!(left["hosts"].as_array().unwrap().len(), 1);
    assert_eq!(left["hosts"][0]["name"], "b.org");
    let o = run(&["forget", "c.org", "--baseline", b]);
    assert_eq!(code(&o), 2);
    assert!(text(&o).contains("not in the baseline"));
}

/// A closed pipe (`domaindrift demo | head -1`) is no crash.
#[test]
fn a_reader_that_goes_away() {
    let mut c = Command::new(env!("CARGO_BIN_EXE_domaindrift"))
        .arg("demo")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    drop(c.stdout.take());
    let o = c.wait_with_output().unwrap();
    assert_eq!((o.status.code(), String::from_utf8_lossy(&o.stderr).as_ref()), (Some(1), ""));
}

#[test]
fn help_and_version() {
    let o = run(&["--help"]);
    assert_eq!(code(&o), 0);
    assert!(text(&o).contains("Exit codes"));
    assert!(text(&run(&["--version"])).contains(env!("CARGO_PKG_VERSION")));
}
