//! A check as text for people, with colours, as Markdown, or as JSON.

use crate::checks::{Finding, Severity};
use crate::diff::Change;
use crate::model::{self, Fact, Host};
use crate::run::{HostReport, Report};
use anstyle::{AnsiColor, Style};
use std::fmt::Write as _;
use std::io::Write as _;

/// `writeln!` to a string, which cannot fail.
macro_rules! out {
    ($o:expr) => { $o.push('\n') };
    ($o:expr, $($arg:tt)*) => {{ let _ = writeln!($o, $($arg)*); }};
}

const BOLD: Style = Style::new().bold();
const DIM: Style = Style::new().dimmed();
const GREEN: Style = AnsiColor::BrightGreen.on_default().bold();
const RED: Style = AnsiColor::BrightRed.on_default().bold();
const YELLOW: Style = AnsiColor::BrightYellow.on_default().bold();
const BLUE: Style = AnsiColor::BrightBlue.on_default().bold();
const CYAN: Style = AnsiColor::BrightCyan.on_default();

/// Values longer than this are cut short unless --all is given.
const SHORT: usize = 110;
/// A change longer than this is shown as two lines.
const TWO_LINES: usize = 62;

const LOGO: [&str; 5] = [
    r" ____                        _       ____       _  __ _   ",
    r"|  _ \  ___  _ __ ___   __ _(_)_ __ |  _ \ _ __(_)/ _| |_ ",
    r"| | | |/ _ \| '_ ` _ \ / _` | | '_ \| | | | '__| | |_| __|",
    r"| |_| | (_) | | | | | | (_| | | | | | |_| | |  | |  _| |_ ",
    r"|____/ \___/|_| |_| |_|\__,_|_|_| |_|____/|_|  |_|_|  \__|",
];
const GRADIENT: [AnsiColor; 5] = [AnsiColor::BrightCyan, AnsiColor::Cyan, AnsiColor::BrightBlue, AnsiColor::Blue, AnsiColor::BrightMagenta];

/// Prints text, with colours when the terminal shows them. A reader that went away, such as
/// `head`, is no reason to complain.
pub fn say(text: &str) {
    let _ = anstream::stdout().write_all(text.as_bytes());
}

pub fn banner(subtitle: &str) -> String {
    let mut o = String::new();
    out!(o);
    for (line, colour) in LOGO.iter().zip(GRADIENT) {
        let style = colour.on_default().bold();
        out!(o, "  {style}{}{style:#}", line.trim_end());
    }
    out!(o, "  {DIM}v{}  |  {subtitle}  |  kindware.dev{DIM:#}", env!("CARGO_PKG_VERSION"));
    out!(o);
    o
}

fn cut(s: &str, all: bool) -> String {
    if all || s.chars().count() <= SHORT { s.to_string() } else { format!("{}...", s.chars().take(SHORT - 3).collect::<String>()) }
}

/// Two long values that differ only past the cut would look the same, so both are shown from
/// shortly before the first difference.
fn cut_pair(old: &str, new: &str, all: bool) -> (String, String) {
    let (o, n) = (cut(old, all), cut(new, all));
    if all || o != n || old == new {
        return (o, n);
    }
    let same = old.chars().zip(new.chars()).take_while(|(a, b)| a == b);
    let skip = same.count().saturating_sub(20);
    let from = |s: &str| {
        let rest: String = s.chars().skip(skip).collect();
        cut(&format!("...{rest}"), false)
    };
    (from(old), from(new))
}

/// "DNS MX", "Mail SPF lookups", "Certificate valid until".
pub fn fact_label(key: &str) -> String {
    format!("{} {}", model::area_label(model::area(key)), model::short(key))
}

fn when(rfc3339: &str) -> String {
    rfc3339.get(..16).map(|s| format!("{} UTC", s.replace('T', " "))).unwrap_or_else(|| rfc3339.to_string())
}

fn values(v: &[String]) -> String {
    if v.is_empty() { "(none)".into() } else { v.join("; ") }
}

fn severity_style(s: Severity) -> Style {
    match s {
        Severity::High => RED,
        Severity::Medium => YELLOW,
        Severity::Low => BLUE,
        Severity::Info => DIM,
    }
}

fn change_line(c: &Change, all: bool) -> (Style, &'static str, String, String) {
    match c {
        Change::Added { key, values: v } => (GREEN, "+ NEW    ", fact_label(key), cut(&values(v), all)),
        Change::Removed { key, values: v } => (RED, "- GONE   ", fact_label(key), cut(&values(v), all)),
        Change::Changed { key, old, new } => {
            let (was, now) = cut_pair(&values(old), &values(new), all);
            (YELLOW, "~ CHANGED", fact_label(key), format!("{was}  ->  {now}"))
        }
        Change::Renewed { key, old_until, new_until } => {
            let (what, same) =
                if key == "reg.expires" { ("Registration", "paid") } else { ("Certificate", "same authority and names, valid") };
            (DIM, "  renewed", what.into(), format!("{same} until {} (was {})", old_or(new_until), old_or(old_until)))
        }
        Change::Moved { key, values: v } => (DIM, "  moved  ", fact_label(key), format!("{}, behind the same CNAME", cut(&values(v), all))),
        Change::Learned { key, values: v } => (DIM, "  noted  ", fact_label(key), cut(&values(v), all)),
        Change::Unchecked { key, why } => (YELLOW, "? UNREAD ", fact_label(key), cut(why, all)),
    }
}

fn old_or(s: &str) -> &str {
    s.get(..10).unwrap_or(s)
}

fn finding(o: &mut String, f: &Finding, indent: &str) {
    let st = severity_style(f.severity);
    out!(o, "{indent}{st}{:<6}{st:#} {BOLD}{}{BOLD:#}", f.severity.to_string(), f.title);
    let pad = format!("{indent}       ");
    for line in wrap(&f.why, 92) {
        out!(o, "{pad}{DIM}{line}{DIM:#}");
    }
    let mut first = true;
    for line in wrap(&f.fix, 87) {
        if first {
            out!(o, "{pad}{GREEN}fix:{GREEN:#} {line}");
            first = false;
        } else {
            out!(o, "{pad}     {line}");
        }
    }
}

fn wrap(s: &str, width: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for w in s.split_whitespace() {
        if !cur.is_empty() && cur.chars().count() + 1 + w.chars().count() > width {
            out.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(w);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Every fact of a name, grouped by area: for `show` and a name's first check.
pub fn facts(o: &mut String, h: &Host, all: bool) {
    let mut area = "";
    for (k, f) in &h.facts {
        let a = model::area(k);
        if a != area {
            area = a;
            out!(o, "      {CYAN}{}{CYAN:#}", model::area_label(a));
        }
        let shown = match f {
            Fact::Values(v) => cut(&values(v), all),
            Fact::Unchecked(why) => format!("{YELLOW}could not check:{YELLOW:#} {}", cut(why, all)),
        };
        out!(o, "        {DIM}{:<24}{DIM:#} {shown}", model::short(k));
    }
}

fn host(o: &mut String, h: &HostReport, all: bool) {
    out!(o);
    out!(o, "  {BOLD}{}{BOLD:#}", h.name);
    let shown: Vec<&Finding> = h.findings.iter().filter(|f| all || f.severity != Severity::Info).collect();
    let hidden = h.findings.len() - shown.len();
    if h.first {
        out!(o, "    {CYAN}first check:{CYAN:#} saved as the baseline; later checks show what changes");
        facts(o, &h.facts, all);
    }
    // One cause, such as a server that does not answer, is told once with all it hides.
    let mut unread: Vec<(&str, Vec<String>)> = Vec::new();
    for c in &h.changes {
        if let Change::Unchecked { key, why } = c {
            match unread.iter_mut().find(|(w, _)| w == why) {
                Some((_, keys)) => keys.push(fact_label(key)),
                None => unread.push((why, vec![fact_label(key)])),
            }
            continue;
        }
        let (st, tag, label, text) = change_line(c, all);
        match c {
            // Too long for one line: what it was, then what it is.
            Change::Changed { old, new, .. } if text.chars().count() > TWO_LINES => {
                out!(o, "    {st}{tag}{st:#} {label}");
                let (was, now) = cut_pair(&values(old), &values(new), all);
                out!(o, "        {DIM}was{DIM:#} {was}");
                out!(o, "        {BOLD}now{BOLD:#} {now}");
            }
            _ => out!(o, "    {st}{tag}{st:#} {label:<26} {text}"),
        }
    }
    for (why, keys) in unread {
        let more = match keys.len() {
            1 => String::new(),
            n => format!(" {DIM}(and {} more){DIM:#}", n - 1),
        };
        out!(o, "    {YELLOW}? UNREAD {YELLOW:#} {:<26} {}{more}", keys[0], cut(why, all));
    }
    for f in &shown {
        finding(o, f, "    ");
    }
    if !h.first && h.changes.is_empty() && shown.is_empty() {
        out!(o, "    {GREEN}[OK]{GREEN:#} no changes, nothing to fix");
    }
    if h.ignored > 0 {
        out!(o, "    {DIM}+ {} ignored, as you asked{DIM:#}", h.ignored);
    }
    if hidden > 0 {
        out!(o, "    {DIM}+ {hidden} for information (--all shows them){DIM:#}");
    }
}

pub fn text(r: &Report, all: bool) -> String {
    let mut out = String::new();
    let o = &mut out;
    let base = match &r.baseline_at {
        Some(b) => format!("  {DIM}(baseline accepted {}){DIM:#}", when(b)),
        None => String::new(),
    };
    out!(o, "  {DIM}{:<10}{DIM:#} {} name{}{base}", "Checked", r.hosts.len(), if r.hosts.len() == 1 { "" } else { "s" });
    for h in &r.hosts {
        host(o, h, all);
    }
    out!(o);
    summary(o, r);
    out
}

fn summary(o: &mut String, r: &Report) {
    let changes = r.changes();
    let unread = r.unchecked();
    let counts = format!(
        "{} high, {} medium, {} low, {} for information",
        r.count(Severity::High),
        r.count(Severity::Medium),
        r.count(Severity::Low),
        r.count(Severity::Info)
    );
    if changes > 0 {
        out!(o, "  {RED}[!!] {changes} CHANGE{}{RED:#}  {counts}", if changes == 1 { "" } else { "S" });
        out!(o, "  {DIM}If they are yours: domaindrift accept{DIM:#}");
    } else {
        let what = if r.hosts.iter().all(|h| h.first) { "BASELINE SAVED" } else { "NO CHANGES" };
        if r.count(Severity::High) + r.count(Severity::Medium) > 0 {
            out!(o, "  {YELLOW}[!!] {what}, BUT FIX THESE{YELLOW:#}  {counts}");
        } else {
            out!(o, "  {GREEN}[OK] {what}{GREEN:#}  {counts}");
        }
    }
    if unread > 0 {
        out!(
            o,
            "  {YELLOW}[??]{YELLOW:#} {unread} thing{} could not be checked this time: that is not a \"no change\"",
            if unread == 1 { "" } else { "s" }
        );
    }
    out!(o, "  {DIM}Read-only: domaindrift only asked questions and changed nothing.{DIM:#}");
}

pub fn markdown(r: &Report) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# DomainDrift report\n");
    let _ = writeln!(s, "- Checked: {}", r.checked_at);
    if let Some(b) = &r.baseline_at {
        let _ = writeln!(s, "- Baseline accepted: {b}");
    }
    let _ = writeln!(s, "- domaindrift {}", r.version);
    let _ = writeln!(
        s,
        "- Changes: {}; findings: {} high, {} medium, {} low, {} for information; could not check: {}\n",
        r.changes(),
        r.count(Severity::High),
        r.count(Severity::Medium),
        r.count(Severity::Low),
        r.count(Severity::Info),
        r.unchecked()
    );
    let md = |t: &str| t.replace('|', "\\|").replace('<', "&lt;");
    for h in &r.hosts {
        let _ = writeln!(s, "## {}\n", h.name);
        if h.first {
            let _ = writeln!(s, "First check: saved as the baseline.\n");
        }
        if !h.changes.is_empty() {
            let _ = writeln!(s, "| Change | What | Value |\n|---|---|---|");
            for c in &h.changes {
                let (_, tag, label, text) = change_line(c, true);
                let _ = writeln!(s, "| {} | {} | {} |", tag.trim(), md(&label), md(&text));
            }
            let _ = writeln!(s);
        }
        for f in &h.findings {
            let _ = writeln!(s, "- **{}** {}. {} Fix: {}", f.severity, md(&f.title), md(&f.why), md(&f.fix));
        }
        if !h.findings.is_empty() {
            let _ = writeln!(s);
        }
        let _ = writeln!(s, "<details><summary>Everything seen</summary>\n\n| What | Value |\n|---|---|");
        for (k, f) in &h.facts.facts {
            let v = match f {
                Fact::Values(v) => values(v),
                Fact::Unchecked(w) => format!("could not check: {w}"),
            };
            let _ = writeln!(s, "| {} | {} |", md(&fact_label(k)), md(&v));
        }
        let _ = writeln!(s, "\n</details>\n");
    }
    s
}

pub fn json(r: &Report) -> String {
    serde_json::to_string_pretty(r).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_and_wrapping() {
        assert_eq!(fact_label("dns.MX"), "DNS MX");
        assert_eq!(fact_label("tls.valid until"), "Certificate valid until");
        assert_eq!(wrap("a b c", 3), ["a b", "c"]);
        assert_eq!(cut(&"x".repeat(200), false).chars().count(), SHORT);
        let long = "x".repeat(200);
        let (o, n) = cut_pair(&format!("{long}old"), &format!("{long}new"), false);
        assert!(o.ends_with("xold") && n.ends_with("xnew") && o.starts_with("..."));
        assert_eq!(cut_pair("a", "b", false), ("a".into(), "b".into()));
        assert_eq!(when("2026-12-13T08:30:00Z"), "2026-12-13 08:30 UTC");
    }
}
