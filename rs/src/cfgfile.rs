//! HAProxy's configuration file, changed safely and by one writer.
//!
//! A new text is first checked by HAProxy itself, then put in place, then HAProxy is reloaded; when the reload fails
//! the previous file comes back and is loaded again. Whoever computed the new text says which old text it started
//! from, so two changes made at the same time cannot overwrite each other: the second is told to start over.
//!
//! On OPNsense the file is generated from the configuration of the firewall and must not be written. There the new text
//! goes to `HELPER`, which takes the panel's blocks out of it, stores them in that configuration and applies it.

use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use crate::lock::Mutex;

/// The program of the OPNsense package that stores and applies a new text. Ends with 0: done, 3: refused, nothing
/// changed, 4: could not be loaded, the previous configuration is back.
const HELPER: &str = "/usr/local/opnsense/scripts/OPNsense/ServerPerimeter/haproxy.php";
const OPNSENSE: bool = cfg!(target_os = "freebsd");
const RELOAD: &str = if OPNSENSE { "timeout 180 /usr/local/opnsense/scripts/OPNsense/ServerPerimeter/haproxy.php reload" } else { "timeout 180 systemctl reload haproxy" };

fn words(s: &str) -> Vec<String> {
    s.split(' ').map(str::to_string).collect()
}

/// Makes HAProxy load its files again.
pub fn reload_haproxy() -> Result<(), String> {
    run(&words(RELOAD)).map_err(|e| format!("{}: {e}", RELOAD.trim_start_matches("timeout 180 ")))
}

/// The configuration as the panel works with it.
pub fn read(path: impl AsRef<std::path::Path>) -> std::io::Result<String> {
    let text = std::fs::read_to_string(path)?;
    Ok(if OPNSENSE { as_entered(&text) } else { text })
}

/// OPNsense indents what an administrator (or this panel) typed into its free fields by four more blanks; without
/// them the text is the one that was entered, and writing it again changes nothing. The tables of the URL protection,
/// which the panel writes at the end of the file, are kept in the global field there; here they stand at the end again.
fn as_entered(text: &str) -> String {
    let (mut entered, mut in_tables) = (false, false);
    let mut tables: Vec<&str> = Vec::new();
    let lines: Vec<&str> = text
        .split('\n')
        .filter_map(|l| {
            entered = entered && l.starts_with("    ");
            let out = if entered { &l[4..] } else { l };
            entered |= l == "    # WARNING: pass through options below this line";
            in_tables |= out.starts_with("# BEGIN HPM-URLGUARD-TABLES");
            if !in_tables {
                return Some(out);
            }
            tables.push(out);
            in_tables = !out.starts_with("# END HPM-URLGUARD-TABLES");
            None
        })
        .collect();
    let mut text = lines.join("\n").trim_end_matches('\n').to_string() + "\n";
    if !tables.is_empty() {
        text += &format!("\n{}\n", tables.join("\n"));
    }
    text
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Unchanged,
    Changed,
    /// the file is no longer the one the change was computed from
    Stale,
    /// HAProxy refused the new text; nothing was touched
    Refused(String),
    /// the reload failed; the previous file is back in place
    RolledBack(String),
    /// the file could not be read or written
    Io(String),
}

pub struct ConfigFile {
    path: PathBuf,
    /// a directory of further configuration files HAProxy is started with, when it exists
    extra_dir: PathBuf,
    check: Vec<String>,
    reload: Vec<String>,
    one_at_a_time: Mutex<()>,
}

pub fn digest(text: &str) -> String {
    Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn tail(s: &str) -> String {
    let t: Vec<char> = s.trim().chars().collect();
    t[t.len().saturating_sub(600)..].iter().collect()
}

/// Runs a command; `Err` carries what it printed, or why it could not be run.
fn run(argv: &[String]) -> Result<(), String> {
    let out = Command::new(&argv[0]).args(&argv[1..]).output().map_err(|e| format!("{}: {e}", argv[0]))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(tail(&format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))))
    }
}

/// Hands the new text to the program that keeps the configuration.
fn through(helper: &str, new: &str) -> Outcome {
    use std::io::Write;
    let ask = || -> std::io::Result<std::process::Output> {
        let mut child = Command::new("timeout").args(["240", helper, "apply"]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn()?;
        // it reads everything before it says anything
        let sent = child.stdin.take().map_or(Ok(()), |mut i| i.write_all(new.as_bytes()));
        let out = child.wait_with_output()?;
        // when it ended early, what it said matters more than the broken pipe
        if out.status.success() { sent.map(|()| out) } else { Ok(out) }
    };
    let out = match ask() {
        Ok(o) => o,
        Err(e) => return Outcome::Io(format!("{helper}: {e}")),
    };
    let said = tail(&format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)));
    match out.status.code() {
        Some(0) => Outcome::Changed,
        Some(3) => Outcome::Refused(said),
        Some(4) => Outcome::RolledBack(said),
        _ => Outcome::Io(format!("{helper}: {}: {said}", out.status)),
    }
}

impl ConfigFile {
    pub fn new(path: &str, extra_dir: &str) -> ConfigFile {
        let bin = ["/usr/sbin/haproxy", "/usr/local/sbin/haproxy"].into_iter().find(|p| std::path::Path::new(p).exists()).unwrap_or("/usr/sbin/haproxy");
        ConfigFile {
            path: path.into(),
            extra_dir: extra_dir.into(),
            // neither may hang this program: both are given three minutes
            check: words(&format!("timeout 180 {bin} -c -f")),
            reload: words(RELOAD),
            one_at_a_time: Mutex::default(),
        }
    }

    #[cfg(test)]
    fn with_commands(path: &str, check: &[&str], reload: &[&str]) -> ConfigFile {
        let own = |v: &[&str]| v.iter().map(|s| s.to_string()).collect();
        ConfigFile { path: path.into(), extra_dir: "/nonexistent".into(), check: own(check), reload: own(reload), one_at_a_time: Mutex::default() }
    }

    /// Puts `new` in place of the text whose digest is `from`.
    pub fn replace(&self, from: &str, new: &str) -> Outcome {
        let _one = self.one_at_a_time.lock().unwrap_or_else(|e| e.into_inner());
        let old = match read(&self.path) {
            Ok(t) => t,
            Err(e) => return Outcome::Io(format!("{}: {e}", self.path.display())),
        };
        if digest(&old) != from {
            return Outcome::Stale;
        }
        if new == old {
            return Outcome::Unchanged;
        }
        if OPNSENSE {
            return through(HELPER, new);
        }
        let name = |suffix: &str| PathBuf::from(format!("{}{suffix}", self.path.display()));
        let (tmp, prev) = (name(".hpm-new"), name(".hpm-prev"));
        let staged = std::fs::write(&tmp, new).and_then(|()| {
            let mode = std::fs::metadata(&self.path)?.permissions().mode();
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))
        });
        if let Err(e) = staged {
            let _ = std::fs::remove_file(&tmp);
            return Outcome::Io(format!("{}: {e}", tmp.display()));
        }
        let mut check = self.check.clone();
        check.push(tmp.to_string_lossy().into_owned());
        if self.extra_dir.is_dir() {
            check.extend(["-f".to_string(), self.extra_dir.to_string_lossy().into_owned()]);
        }
        if let Err(why) = run(&check) {
            let _ = std::fs::remove_file(&tmp);
            return Outcome::Refused(why);
        }
        if let Err(e) = std::fs::copy(&self.path, &prev).and_then(|_| std::fs::rename(&tmp, &self.path)) {
            let _ = std::fs::remove_file(&tmp);
            return Outcome::Io(format!("{}: {e}", self.path.display()));
        }
        match run(&self.reload) {
            Ok(()) => Outcome::Changed,
            Err(why) => {
                if let Err(e) = std::fs::copy(&prev, &self.path) {
                    return Outcome::Io(format!("reload failed ({why}) and the previous file could not be put back from {}: {e}", prev.display()));
                }
                let _ = run(&self.reload);
                Outcome::RolledBack(why)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(tag: &str) -> (PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("gw-cfg-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("haproxy.cfg");
        std::fs::write(&p, "global\n    daemon\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        (dir, p.to_string_lossy().into_owned())
    }

    #[test]
    fn checked_placed_reloaded() {
        let (dir, p) = file("ok");
        let c = ConfigFile::with_commands(&p, &["grep", "-q", "defaults"], &["true"]);
        let old = std::fs::read_to_string(&p).unwrap();
        assert_eq!(c.replace("0000", "x"), Outcome::Stale, "computed from another text");
        assert_eq!(c.replace(&digest(&old), &old), Outcome::Unchanged);
        assert!(matches!(c.replace(&digest(&old), "global\n"), Outcome::Refused(_)), "the check does not accept it");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), old);
        assert!(!dir.join("haproxy.cfg.hpm-new").exists());
        let new = format!("{old}defaults\n    mode http\n");
        assert_eq!(c.replace(&digest(&old), &new), Outcome::Changed);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), new);
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o640, "the file keeps its permissions");
        assert_eq!(std::fs::read_to_string(dir.join("haproxy.cfg.hpm-prev")).unwrap(), old);
        assert_eq!(c.replace(&digest(&old), "y"), Outcome::Stale, "a second change computed from the old text starts over");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn free_fields_read_as_they_were_entered() {
        let made = "global\n    daemon\n    # WARNING: pass through options below this line\n        lua-load x\n    backend be_hpm\n        mode http\n    \n\ndefaults\n    log     global\nfrontend a\n    # WARNING: pass through options below this line\n    # BEGIN X\n        http-request y\n\n# Backend\nbackend b\n    server s 1\n";
        let text = as_entered(made);
        assert!(text.contains("\n    lua-load x\nbackend be_hpm\n    mode http\n\n\ndefaults\n    log     global\n"), "{text}");
        let with = made.replace("        mode http\n", "        mode http\n    # BEGIN HPM-URLGUARD-TABLES (x)\n    backend st_url_60\n        stick-table y\n    # END HPM-URLGUARD-TABLES\n");
        assert_eq!(as_entered(&with), text.clone() + "\n# BEGIN HPM-URLGUARD-TABLES (x)\nbackend st_url_60\n    stick-table y\n# END HPM-URLGUARD-TABLES\n");
        assert!(text.contains("\n# BEGIN X\n    http-request y\n\n# Backend\nbackend b\n    server s 1\n"), "{text}");
    }

    #[test]
    fn the_answer_of_a_helper() {
        let dir = std::env::temp_dir().join(format!("sp-helper-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sh = dir.join("helper");
        std::fs::write(&sh, "#!/bin/sh\nread n; echo \"got $1 $n\"; exit $n\n").unwrap();
        std::fs::set_permissions(&sh, std::fs::Permissions::from_mode(0o755)).unwrap();
        let h = sh.to_str().unwrap();
        assert_eq!(through(h, "0\n"), Outcome::Changed);
        assert_eq!(through(h, "3\n"), Outcome::Refused("got apply 3".into()));
        assert_eq!(through(h, "4\n"), Outcome::RolledBack("got apply 4".into()));
        assert!(matches!(through(h, "1\n"), Outcome::Io(_)));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_failed_reload_brings_the_old_file_back() {
        let (dir, p) = file("back");
        let c = ConfigFile::with_commands(&p, &["true"], &["sh", "-c", "echo cannot reload >&2; exit 1"]);
        let old = std::fs::read_to_string(&p).unwrap();
        assert_eq!(c.replace(&digest(&old), "broken at run time\n"), Outcome::RolledBack("cannot reload".into()));
        assert_eq!(std::fs::read_to_string(&p).unwrap(), old);
        let _ = std::fs::remove_dir_all(dir);
    }
}
