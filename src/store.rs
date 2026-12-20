//! The accepted baseline: one JSON file holding every name watched.

use crate::model::{SCHEMA, Snapshot};
use std::path::{Path, PathBuf};

/// DOMAINDRIFT_DATA, else %LOCALAPPDATA%\domaindrift, else $XDG_STATE_HOME/domaindrift or
/// ~/.local/state/domaindrift.
pub fn default_dir() -> Result<PathBuf, String> {
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if let Some(d) = env("DOMAINDRIFT_DATA") {
        return Ok(d);
    }
    if cfg!(windows) {
        if let Some(d) = env("LOCALAPPDATA") {
            return Ok(d.join("domaindrift"));
        }
    } else {
        if let Some(d) = env("XDG_STATE_HOME") {
            return Ok(d.join("domaindrift"));
        }
        if let Some(h) = env("HOME") {
            return Ok(h.join(".local").join("state").join("domaindrift"));
        }
    }
    Err(
        "cannot tell where to keep the baseline: set DOMAINDRIFT_DATA or use --baseline FILE"
            .into(),
    )
}

/// The baseline, or None if there is none yet. A damaged file is an error, never a fresh start.
pub fn load(path: &Path) -> Result<Option<Snapshot>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    let mut s: Snapshot = serde_json::from_str(&text).map_err(|e| {
        format!(
            "{} is damaged ({e}); move it away to start a new baseline",
            path.display()
        )
    })?;
    if s.schema > SCHEMA {
        return Err(format!(
            "{} was written by a newer domaindrift (schema {}); update domaindrift",
            path.display(),
            s.schema
        ));
    }
    // 0.1.0 kept whole addresses, also when a sign-in page had put a token in them
    for h in &mut s.hosts {
        for (k, f) in std::mem::take(&mut h.facts) {
            h.set(&k, f);
        }
    }
    Ok(Some(s))
}

/// Writes to a temporary file next to it, then renames, so a crash never leaves half a file.
pub fn save(path: &Path, s: &Snapshot) -> Result<(), String> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let json = serde_json::to_string_pretty(s).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json + "\n")
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("cannot replace {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Host;

    #[test]
    fn save_load_and_damage() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("sub").join("baseline.json");
        assert_eq!(load(&p).unwrap(), None);
        let s = Snapshot::new("2026-12-13T00:00:00Z".into(), vec![Host::new("x.org")]);
        save(&p, &s).unwrap();
        assert_eq!(load(&p).unwrap(), Some(s));
        let old = r#"{"schema":1,"tool":"domaindrift","version":"0.1.0","collected_at":"x","hosts":[{"name":"x.org","facts":{"web.https":{"values":["https://x.org/ 302 -> https://l.example/?t=secret (outside)"]}}}]}"#;
        std::fs::write(&p, old).unwrap();
        let host = &load(&p).unwrap().unwrap().hosts[0];
        let got = host.get("web.https").unwrap();
        assert_eq!(
            got,
            ["https://x.org/ 302 -> https://l.example/?... (outside)"]
        );
        std::fs::write(&p, "{ half").unwrap();
        assert!(load(&p).unwrap_err().contains("damaged"));
        std::fs::write(
            &p,
            r#"{"schema":99,"tool":"domaindrift","version":"9","collected_at":"x","hosts":[]}"#,
        )
        .unwrap();
        assert!(load(&p).unwrap_err().contains("newer"));
    }
}
