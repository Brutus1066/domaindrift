//! The interactive menu: numbered choices, one line of input each. It needs no special
//! terminal support, so it works the same in PowerShell, cmd and any Linux shell.

use crate::{CheckArgs, OutputArgs, check, show};
use anstream::{print, println};
use anstyle::{AnsiColor, Style};
use domaindrift::{demo, report, store};
use std::io::{BufRead, Write};
use std::path::PathBuf;

const KEY: Style = AnsiColor::BrightCyan.on_default().bold();
const DIM: Style = Style::new().dimmed();
const RED: Style = AnsiColor::BrightRed.on_default().bold();

#[derive(Clone, Copy)]
enum Choice {
    Check,
    Add,
    Show,
    Accept,
    Report,
    Demo,
}

const ITEMS: [(Choice, &str); 6] = [
    (Choice::Check, "Check what changed on the names you watch"),
    (Choice::Add, "Add names to watch (and check them)"),
    (Choice::Show, "Show everything seen for a name"),
    (Choice::Accept, "Accept what the names look like now"),
    (Choice::Report, "Check and save a report file"),
    (Choice::Demo, "Demo with made-up names (offline)"),
];

/// One line from the user; `None` at end of input.
fn ask(prompt: &str) -> Option<String> {
    print!("  {KEY}{prompt}{KEY:#} ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    match std::io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.trim().to_string()),
    }
}

fn words(s: &str) -> Vec<String> {
    s.split([' ', ','])
        .filter(|w| !w.is_empty())
        .map(String::from)
        .collect()
}

/// Whether any name is watched yet.
fn watching() -> bool {
    store::default_dir()
        .and_then(|d| store::load(&d.join("baseline.json")))
        .is_ok_and(|b| b.is_some_and(|b| !b.hosts.is_empty()))
}

/// Names typed now, or none to use the watched ones. `None`: nothing to do.
fn names_for(prompt: &str) -> Option<Vec<String>> {
    let names = words(&ask(prompt)?);
    if names.is_empty() && !watching() {
        println!("  {DIM}No names yet: type some, such as example.com www.example.com{DIM:#}");
        return None;
    }
    Some(names)
}

pub fn run() -> Result<u8, String> {
    report::banner("watch your domains and see what changed");
    loop {
        for (i, (_, text)) in ITEMS.iter().enumerate() {
            println!("   {KEY}[{}]{KEY:#} {text}", i + 1);
        }
        println!("   {KEY}[q]{KEY:#} Quit");
        println!();
        let Some(answer) = ask("choose >") else { break };
        if answer.eq_ignore_ascii_case("q") {
            break;
        }
        let picked = answer
            .parse::<usize>()
            .ok()
            .and_then(|n| ITEMS.get(n.checked_sub(1)?));
        let Some(&(choice, _)) = picked else {
            println!("  {DIM}Type a number from the list, or q.{DIM:#}\n");
            continue;
        };
        let with = |names: Vec<String>| CheckArgs {
            names,
            ..CheckArgs::default()
        };
        let done = match choice {
            Choice::Check => match watching() {
                true => check(&with(Vec::new()), false).map(drop),
                false => {
                    println!("  {DIM}No names watched yet: add some first.{DIM:#}");
                    Ok(())
                }
            },
            Choice::Add => match ask("names >").map(|a| words(&a)) {
                Some(n) if !n.is_empty() => check(&with(n), false).map(drop),
                _ => Ok(()),
            },
            Choice::Show => match names_for("names (Enter for all watched) >") {
                Some(n) => show(&with(n)).map(drop),
                None => Ok(()),
            },
            Choice::Accept => {
                println!(
                    "  {DIM}Only accept after checking every change: accepted ones are no longer shown.{DIM:#}"
                );
                match ask("type yes to accept >") {
                    Some(a) if a.eq_ignore_ascii_case("yes") && watching() => {
                        check(&with(Vec::new()), true).map(drop)
                    }
                    _ => {
                        println!("  {DIM}Nothing accepted.{DIM:#}");
                        Ok(())
                    }
                }
            }
            Choice::Report => match names_for("names (Enter for all watched) >") {
                Some(n) => {
                    let day = jiff::Timestamp::now().strftime("%Y-%m-%d").to_string();
                    let name = format!("domaindrift-report-{day}.md");
                    let path = std::path::absolute(&name).unwrap_or_else(|_| PathBuf::from(name));
                    check(
                        &CheckArgs {
                            out: OutputArgs {
                                report: Some(path),
                                ..OutputArgs::default()
                            },
                            ..with(n)
                        },
                        false,
                    )
                    .map(drop)
                }
                None => Ok(()),
            },
            Choice::Demo => {
                crate::output(&demo::report(), &OutputArgs::default(), "demo").map(drop)
            }
        };
        if let Err(e) = done {
            println!("  {RED}error:{RED:#} {e}");
        }
        println!();
    }
    println!();
    Ok(0)
}
