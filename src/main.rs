use clap::{Args, Parser, Subcommand};
use domaindrift::checks::Severity;
use domaindrift::collect::{self, Options};
use domaindrift::live::Live;
use domaindrift::model::{self, Snapshot};
use domaindrift::run::{self, Ignore};
use domaindrift::{demo, report, store};
use serde::Deserialize;
use std::io::IsTerminal;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod menu;

/// Watch your own domains and see what changed: DNS records, mail policy (SPF, DMARC, MTA-STS,
/// DKIM), the TLS certificate, the registration and where http:// and https:// lead, compared
/// with a baseline you accept. Read-only: it asks questions and changes nothing.
#[derive(Parser)]
#[command(name = "domaindrift", version, after_help = EXIT_HELP, args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    check: CheckArgs,
}

const EXIT_HELP: &str = "Exit codes (the same in every Kindware tool): 0 nothing to report, 1 findings at --fail-on or worse, 2 could not check or could not run, 3 changed since the baseline but nothing wrong.
The baseline is kept in %LOCALAPPDATA%\\domaindrift (or ~/.local/state/domaindrift); DOMAINDRIFT_DATA changes it.";

#[derive(Subcommand)]
enum Command {
    /// The interactive menu (also shown when run in a terminal with no arguments).
    Menu,
    /// Check names and show what changed since the baseline (the default). Names checked for
    /// the first time are added to the baseline.
    Check(CheckArgs),
    /// Check names and accept what they look like now as the new baseline.
    Accept(CheckArgs),
    /// Show everything seen for names now, without the baseline.
    Show(CheckArgs),
    /// Stop watching names: remove them from the baseline.
    Forget {
        /// The names to remove.
        #[arg(required = true)]
        names: Vec<String>,
        /// Use this baseline file instead of the usual one.
        #[arg(long, value_name = "FILE")]
        baseline: Option<PathBuf>,
    },
    /// Show an example with made-up names, offline.
    Demo {
        #[command(flatten)]
        out: OutputArgs,
    },
}

#[derive(Args, Clone, Default)]
struct OutputArgs {
    /// Print JSON instead of text.
    #[arg(long)]
    json: bool,
    /// Also save a report: Markdown (.md) or JSON (.json).
    #[arg(long, value_name = "FILE")]
    report: Option<PathBuf>,
    /// Show findings for information and long values in full.
    #[arg(long)]
    all: bool,
    /// Exit with 1 for findings at this level or worse.
    #[arg(long, value_enum, default_value = "high", value_name = "LEVEL")]
    fail_on: FailOn,
}

#[derive(Clone, Copy, Default, clap::ValueEnum)]
enum FailOn {
    #[default]
    High,
    Medium,
    Low,
    Never,
}

impl FailOn {
    fn level(self) -> Option<Severity> {
        match self {
            FailOn::High => Some(Severity::High),
            FailOn::Medium => Some(Severity::Medium),
            FailOn::Low => Some(Severity::Low),
            FailOn::Never => None,
        }
    }
}

#[derive(Args, Clone, Default)]
struct CheckArgs {
    /// Names to check, such as example.com www.example.com. Without names: those in --config,
    /// else every name in the baseline.
    names: Vec<String>,
    /// A TOML file listing the names (names = [...]) and DKIM selectors (dkim = [...]).
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
    /// DKIM selectors to read, such as google or selector1 (repeatable).
    #[arg(long, value_name = "SELECTOR")]
    dkim: Vec<String>,
    /// Ask this DNS server instead of the system's, such as 1.1.1.1.
    #[arg(long, value_name = "IP")]
    resolver: Option<IpAddr>,
    /// Also connect to private, loopback and link-local addresses (your own internal names).
    #[arg(long)]
    allow_private: bool,
    /// Do not ask the domain registries until when the domains are registered.
    #[arg(long)]
    no_registry: bool,
    /// Do not report this: web.Server, web.no-csp, dns.*, or for one name "www.example.com dns.A"
    /// (repeatable).
    #[arg(long, value_name = "WHAT")]
    ignore: Vec<String>,
    /// Use this baseline file instead of the usual one.
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,
    #[command(flatten)]
    out: OutputArgs,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    dkim: Vec<String>,
    #[serde(default)]
    ignore: Vec<String>,
}

/// What to check, and what not to report.
struct Targets {
    names: Vec<String>,
    dkim: Vec<String>,
    ignore: Ignore,
}

fn read_config(p: &Path) -> Result<Config, String> {
    let text = std::fs::read_to_string(p).map_err(|e| format!("cannot read {}: {e}", p.display()))?;
    toml::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))
}

fn baseline_path(a: &CheckArgs) -> Result<PathBuf, String> {
    match &a.baseline {
        Some(p) => Ok(p.clone()),
        None => Ok(store::default_dir()?.join("baseline.json")),
    }
}

/// The names asked for, normalized, in order and without repeats.
fn targets(a: &CheckArgs, base: Option<&Snapshot>) -> Result<Targets, String> {
    let cfg = match &a.config {
        Some(p) => read_config(p)?,
        None => Config::default(),
    };
    let mut raw: Vec<String> = a.names.clone();
    if raw.is_empty() {
        raw = cfg.names.clone();
    }
    if raw.is_empty()
        && let Some(b) = base
    {
        raw = b.hosts.iter().map(|h| h.name.clone()).collect();
    }
    if raw.is_empty() {
        return Err("give the names to check, such as: domaindrift example.com www.example.com".into());
    }
    let mut names = Vec::new();
    for r in raw {
        let n = model::name_from(&r)?;
        if !names.contains(&n) {
            names.push(n);
        }
    }
    let mut dkim: Vec<String> = cfg.dkim.into_iter().chain(a.dkim.iter().cloned()).collect();
    for s in &dkim {
        if s.is_empty() || !s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) {
            return Err(format!("`{s}` is not a DKIM selector"));
        }
    }
    dkim.sort();
    dkim.dedup();
    let ignore = Ignore::parse(&cfg.ignore.into_iter().chain(a.ignore.iter().cloned()).collect::<Vec<_>>())?;
    Ok(Targets { names, dkim, ignore })
}

fn now() -> (String, i64) {
    let t = jiff::Timestamp::now();
    (t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string(), t.as_second())
}

fn collect_now(a: &CheckArgs, names: &[String], dkim: Vec<String>) -> Result<(Snapshot, i64), String> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    let opts = Options { allow_private: a.allow_private, dkim, registry: !a.no_registry, cache: store::default_dir().ok() };
    let hosts = rt.block_on(async {
        let net = Live::new(a.resolver)?;
        Ok::<_, String>(collect::collect(&net, names, &opts).await)
    })?;
    let (at, secs) = now();
    Ok((Snapshot::new(at, hosts), secs))
}

fn save_report(r: &run::Report, out: &OutputArgs) -> Result<(), String> {
    if let Some(p) = &out.report {
        let text = match p.extension().and_then(|e| e.to_str()) {
            Some("json") => report::json(r),
            Some("md") => report::markdown(r),
            _ => return Err("--report needs a file ending in .md or .json".into()),
        };
        std::fs::write(p, text).map_err(|e| format!("cannot write {}: {e}", p.display()))?;
    }
    Ok(())
}

fn output(r: &run::Report, out: &OutputArgs, subtitle: &str) -> Result<ExitCode, String> {
    save_report(r, out)?;
    if out.json {
        report::say(&(report::json(r) + "\n"));
    } else {
        report::say(&(report::banner(subtitle) + &report::text(r, out.all)));
        if let Some(p) = &out.report {
            report::say(&format!("  Report saved to {}\n", p.display()));
        }
    }
    Ok(ExitCode::from(r.exit_code(out.fail_on.level())))
}

fn check(a: &CheckArgs, accept: bool) -> Result<ExitCode, String> {
    let path = baseline_path(a)?;
    let base = store::load(&path)?;
    let t = targets(a, base.as_ref())?;
    let (snap, secs) = collect_now(a, &t.names, t.dkim)?;
    let r = run::build(base.as_ref(), &snap, secs, &t.ignore);
    let updated = run::updated_baseline(base.as_ref(), &snap, accept);
    if base.as_ref() != Some(&updated) {
        store::save(&path, &updated)?;
    }
    let code = output(&r, &a.out, if accept { "accept" } else { "check" })?;
    if accept && !a.out.json {
        report::say(&format!(
            "  Accepted {} name{} as the baseline ({}). What could not be checked keeps its old value.\n",
            t.names.len(),
            if t.names.len() == 1 { "" } else { "s" },
            path.display()
        ));
        return Ok(ExitCode::from(if r.unchecked() > 0 { kindware_core::exit::COULD_NOT_RUN } else { kindware_core::exit::CLEAN }));
    }
    Ok(code)
}

fn show(a: &CheckArgs) -> Result<ExitCode, String> {
    let path = baseline_path(a).ok();
    let base = path.as_deref().map(store::load).transpose()?.flatten();
    let t = targets(a, base.as_ref())?;
    let (snap, secs) = collect_now(a, &t.names, t.dkim)?;
    let r = run::build(None, &snap, secs, &t.ignore);
    save_report(&r, &a.out)?;
    if a.out.json {
        report::say(&(report::json(&r) + "\n"));
    } else {
        let mut text = report::banner("show");
        for h in &r.hosts {
            text += &format!("  {}\n", h.name);
            report::facts(&mut text, &h.facts, a.out.all);
            text.push('\n');
        }
        report::say(&text);
    }
    let unread = r.unchecked();
    Ok(ExitCode::from(if unread > 0 { kindware_core::exit::COULD_NOT_RUN } else { kindware_core::exit::CLEAN }))
}

fn forget(names: &[String], baseline: Option<&PathBuf>) -> Result<ExitCode, String> {
    let path = match baseline {
        Some(p) => p.clone(),
        None => store::default_dir()?.join("baseline.json"),
    };
    let Some(mut base) = store::load(&path)? else {
        return Err(format!("there is no baseline at {}", path.display()));
    };
    let mut gone = Vec::new();
    for n in names {
        let n = model::name_from(n)?;
        let before = base.hosts.len();
        base.hosts.retain(|h| h.name != n);
        if base.hosts.len() == before {
            return Err(format!("{n} is not in the baseline"));
        }
        gone.push(n);
    }
    store::save(&path, &base)?;
    report::say(&format!("Removed from the baseline: {}\n", gone.join(", ")));
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let bare = std::env::args_os().len() == 1 && std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let result = match &cli.command {
        None if bare => menu::run().map(ExitCode::from),
        Some(Command::Menu) => menu::run().map(ExitCode::from),
        None => check(&cli.check, false),
        Some(Command::Check(a)) => check(a, false),
        Some(Command::Accept(a)) => check(a, true),
        Some(Command::Show(a)) => show(a),
        Some(Command::Forget { names, baseline }) => forget(names, baseline.as_ref()),
        Some(Command::Demo { out }) => output(&demo::report(), out, "demo with made-up names"),
    };
    match result {
        Ok(c) => c,
        Err(e) => {
            anstream::eprintln!("domaindrift: {e}");
            kindware_core::exit::could_not_run()
        }
    }
}
