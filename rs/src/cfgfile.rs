//! HAProxy's configuration file, changed safely and by one writer.
//!
//! A new text is first checked by HAProxy itself, then put in place, then HAProxy is reloaded; when the reload fails
//! the previous file comes back and is loaded again. Whoever computed the new text says which old text it started
//! from, so two changes made at the same time cannot overwrite each other: the second is told to start over.

use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use crate::lock::Mutex;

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

impl ConfigFile {
    pub fn new(path: &str, extra_dir: &str) -> ConfigFile {
        let bin = ["/usr/sbin/haproxy", "/usr/local/sbin/haproxy"].into_iter().find(|p| std::path::Path::new(p).exists()).unwrap_or("/usr/sbin/haproxy");
        let words = |s: &str| s.split(' ').map(str::to_string).collect::<Vec<_>>();
        ConfigFile {
            path: path.into(),
            extra_dir: extra_dir.into(),
            // neither may hang this program: both are given three minutes
            check: words(&format!("timeout 180 {bin} -c -f")),
            reload: words("timeout 180 systemctl reload haproxy"),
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
        let old = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) => return Outcome::Io(format!("{}: {e}", self.path.display())),
        };
        if digest(&old) != from {
            return Outcome::Stale;
        }
        if new == old {
            return Outcome::Unchanged;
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
    fn a_failed_reload_brings_the_old_file_back() {
        let (dir, p) = file("back");
        let c = ConfigFile::with_commands(&p, &["true"], &["sh", "-c", "echo cannot reload >&2; exit 1"]);
        let old = std::fs::read_to_string(&p).unwrap();
        assert_eq!(c.replace(&digest(&old), "broken at run time\n"), Outcome::RolledBack("cannot reload".into()));
        assert_eq!(std::fs::read_to_string(&p).unwrap(), old);
        let _ = std::fs::remove_dir_all(dir);
    }
}
