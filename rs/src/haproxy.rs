//! HAProxy's runtime interface (the admin socket) and its map files.
//!
//! A map lives in two places: the file HAProxy loads when it starts or reloads, and the copy in the running process.
//! `Maps::sync` makes both equal to a wanted list. The running copy is read in full only now and then; between full
//! reads the last known state is trusted, so an unchanged map costs nothing.
//!
//! HAProxy answers visitors with the same thread that carries out these commands, and finds an entry to delete by
//! looking through the whole list (7 ms among 100,000). So changes go over in bundles, and a list that loses many of
//! its entries is loaded anew instead.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use crate::lock::Mutex;
use std::time::{Duration, Instant};

/// The running copy is read again in full at the latest after this long.
const FULL_READ_EVERY: Duration = Duration::from_secs(300);

/// Maps HAProxy only loads once the matching feature is in its configuration. Not loaded is not an error for them.
const OPTIONAL: [&str; 14] = [
    "rl_exempt", "bot_ua", "bot_ver", "bot_chal", "bot_host", "bot_rl", "bot_rl_site", "bot_path", "bot_fake", "url_rl", "url_rlw", "url_rln", "url_rla",
    "url_rls",
];

/// Lists that let visitors through. HAProxy before 2.4 cannot swap a list in one step; these are never emptied there to
/// be loaded anew, or those visitors would be turned away for that moment.
const LETS_IN: [&str; 8] = ["wl", "mode_allow", "chal_ok", "rl_exempt", "google_ok", "google_ua", "rdns_allow", "bot_ver"];

/// Bytes of one bundle of commands; HAProxy takes a line of up to `tune.bufsize` (16,384 as it comes).
const BUNDLE: usize = 8000;

/// Entries looked at for deletions that are still fine one by one (70 ns each: 0.15 s in all).
const LOOKS: usize = 2_000_000;

/// Entries looked at in one bundle of deletions, during which HAProxy does nothing else (14 ms).
const LOOKS_AT_ONCE: usize = 200_000;

/// One argument of a runtime command: backslash, `;` (it separates commands), blanks and `<` are escaped. User agents
/// and URLs come from visitors; an unescaped `;` would run a second command on the socket.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        if matches!(c, '\\' | ';' | ' ' | '\t' | '<') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

pub struct Socket(pub PathBuf);

impl Socket {
    /// Sends one command and returns the answer.
    pub fn command(&self, cmd: &str) -> std::io::Result<String> {
        if cmd.contains(['\n', '\r']) {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "a runtime command cannot contain a line break"));
        }
        let mut s = UnixStream::connect(&self.0)?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        s.set_write_timeout(Some(Duration::from_secs(5)))?;
        s.write_all(cmd.as_bytes())?;
        s.write_all(b"\n")?;
        let mut out = Vec::new();
        s.read_to_end(&mut out)?;
        Ok(String::from_utf8_lossy(&out).trim().to_string())
    }

    fn quiet(&self, cmd: &str) -> Option<String> {
        self.command(cmd).map_err(|e| eprintln!("serverperimeter: HAProxy runtime not reachable ({}): {e}", cmd.split(' ').take(3).collect::<Vec<_>>().join(" "))).ok()
    }

    /// What a loaded map (`path`) says of a key; `None` when nothing matches or HAProxy does not answer.
    pub fn lookup(&self, path: &str, key: &str) -> Option<String> {
        static VALUE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r#"found=yes.*?value="([^"]*)""#).expect("pattern"));
        let out = self.command(&format!("get map {path} {}", escape(key))).ok()?;
        VALUE.captures(&out).map(|c| c[1].to_string())
    }

    /// The process id of the running worker. It changes on a reload, after which the maps are what the files say.
    pub fn pid(&self) -> Option<String> {
        self.quiet("show info")?.lines().find_map(|l| l.strip_prefix("Pid:").map(|p| p.trim().to_string()))
    }
}

enum Running {
    /// key → value, and the keys that are there more than once
    Entries(HashMap<String, String>, HashSet<String>),
    NotLoaded,
}

struct Known {
    read_at: Instant,
    entries: HashMap<String, String>,
    pid: Option<String>,
    /// entries were added to the running copy alone (`add`); the file follows at the next `sync`
    file_behind: bool,
}

/// How often a map was brought in line, how often nothing had to be done, how often the running copy was read in
/// full, and how long the last time took (ms).
#[derive(Default, Clone, serde::Serialize)]
pub struct Work {
    n: u64,
    skip: u64,
    full: u64,
    ms: f64,
}

pub struct Maps {
    pub dir: PathBuf,
    pub socket: Socket,
    known: Mutex<HashMap<String, Known>>,
    work: Mutex<std::collections::BTreeMap<String, Work>>,
}

pub type Items = [(String, String)];

/// Writes `key value` lines, replacing the file in one step. An unchanged file is left alone.
pub fn write_file(path: &Path, items: &Items) -> std::io::Result<()> {
    let data: String = items.iter().map(|(k, v)| format!("{k} {v}\n")).collect();
    if std::fs::read_to_string(path).is_ok_and(|old| old == data) {
        return Ok(());
    }
    let tmp = path.with_extension(format!("map.tmp{}", std::process::id()));
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(data.as_bytes())?;
    f.sync_all()?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(&tmp, path)
}

impl Maps {
    pub fn new(dir: PathBuf, socket: PathBuf) -> Maps {
        Maps { dir, socket: Socket(socket), known: Mutex::default(), work: Mutex::default() }
    }

    pub fn work(&self) -> std::collections::BTreeMap<String, Work> {
        self.work.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.map"))
    }

    fn running(&self, name: &str, path: &str) -> Option<Running> {
        let out = self.socket.quiet(&format!("show map {path}"))?;
        if out.starts_with("Unknown map identifier") {
            if OPTIONAL.contains(&name) {
                return Some(Running::NotLoaded);
            }
            eprintln!("serverperimeter: HAProxy has not loaded {path} (is it in the configuration?)");
            return None;
        }
        let (mut entries, mut dups) = (HashMap::new(), HashSet::new());
        for line in out.lines() {
            let mut p = line.splitn(3, ' ');
            match (p.next(), p.next()) {
                (Some(id), Some(key)) if id.starts_with("0x") => {
                    if entries.insert(key.to_string(), p.next().unwrap_or("").to_string()).is_some() {
                        dups.insert(key.to_string());
                    }
                }
                _ if line.trim().is_empty() => {}
                _ => {
                    eprintln!("serverperimeter: show map {path}: {}", line.trim());
                    return None;
                }
            }
        }
        Some(Running::Entries(entries, dups))
    }

    /// The running copy of a map as HAProxy reports it; `None` when it cannot be read or is not loaded.
    pub fn running_entries(&self, name: &str) -> Option<HashMap<String, String>> {
        match self.running(name, &self.path(name).to_string_lossy())? {
            Running::Entries(e, _) => Some(e),
            Running::NotLoaded => None,
        }
    }

    /// Waits until no list is being changed.
    pub fn touch(&self) {
        drop(self.known.lock());
    }

    /// Many changes at once, `most` of them in one line. Every one is carried out, also after one that is refused.
    fn bundle(&self, name: &str, cmds: impl Iterator<Item = String>, most: usize) -> bool {
        let (mut ok, mut line, mut n) = (true, String::new(), 0);
        let send = |line: &str| match self.socket.quiet(line) {
            Some(out) if out.is_empty() => true,
            Some(out) => {
                eprintln!("serverperimeter: {name}: {}", out.lines().filter(|l| !l.trim().is_empty()).take(5).collect::<Vec<_>>().join("; "));
                false
            }
            None => false,
        };
        for c in cmds {
            if c.contains(['\n', '\r']) {
                eprintln!("serverperimeter: {name}: an entry with a line break is left out");
                ok = false;
                continue;
            }
            if n > 0 && (n >= most || line.len() + c.len() >= BUNDLE) {
                ok &= send(&line);
                line.clear();
                n = 0;
            }
            if n > 0 {
                line.push(';');
            }
            line.push_str(&c);
            n += 1;
        }
        if n > 0 {
            ok &= send(&line);
        }
        ok
    }

    /// Loads the running copy anew: in one step where HAProxy can (2.4 and later), else emptied and filled.
    /// `None`: not possible for this list.
    fn reload(&self, name: &str, path: &str, items: &Items, want: &HashMap<String, String>) -> Option<bool> {
        let version = self.socket.quiet(&format!("prepare map {path}")).and_then(|o| o.strip_prefix("New version created: ").and_then(|v| v.trim().parse::<u64>().ok()));
        let mut done = HashSet::new();
        let at = version.map(|v| format!("@{v} ")).unwrap_or_default();
        let adds = items.iter().filter(|(k, _)| done.insert(k.as_str())).map(|(k, _)| format!("add map {at}{path} {} {}", escape(k), escape(&want[k])));
        match version {
            Some(v) => {
                let ok = self.bundle(name, adds, usize::MAX);
                Some(self.bundle(name, std::iter::once(format!("commit map @{v} {path}")), 1) && ok)
            }
            None if LETS_IN.contains(&name) => None,
            None => Some(self.bundle(name, std::iter::once(format!("clear map {path}")), 1) && self.bundle(name, adds, usize::MAX)),
        }
    }

    /// One change in the running copy; the error text on failure.
    fn change(&self, op: &str, path: &str, key: &str, value: Option<&str>) -> Result<(), String> {
        let mut cmd = format!("{op} map {path} {}", escape(key));
        if let Some(v) = value {
            cmd.push(' ');
            cmd.push_str(&escape(v));
        }
        match self.socket.quiet(&cmd) {
            None => Err("runtime not reachable".into()),
            Some(out) if out.is_empty() => Ok(()),
            Some(out) => Err(out),
        }
    }

    /// Makes the file and the running copy equal to `items`. `false`: the running copy could not be brought in line;
    /// the file is written all the same, so a reload repairs it.
    pub fn sync(&self, name: &str, items: &Items) -> bool {
        let started = Instant::now();
        let mut this = Work::default();
        let ok = self.bring_in_line(name, items, &mut this);
        let mut g = self.work.lock().unwrap_or_else(|e| e.into_inner());
        let w = g.entry(name.to_string()).or_default();
        *w = Work { n: w.n + 1, skip: w.skip + this.skip, full: w.full + this.full, ms: (started.elapsed().as_secs_f64() * 100_000.0).round() / 100.0 };
        ok
    }

    fn bring_in_line(&self, name: &str, items: &Items, work: &mut Work) -> bool {
        let path = self.path(name);
        let path_s = path.to_string_lossy().into_owned();
        let want: HashMap<String, String> = items.iter().cloned().collect();
        let pid = self.socket.pid();
        let mut known = self.known.lock().unwrap_or_else(|e| e.into_inner());
        let trusted = known.get(name).filter(|k| pid.is_some() && k.pid == pid && k.read_at.elapsed() < FULL_READ_EVERY);
        if trusted.is_some_and(|k| k.entries == want && !k.file_behind) {
            work.skip = 1;
            return true;
        }
        if let Err(e) = write_file(&path, items) {
            eprintln!("serverperimeter: {path_s}: {e}");
            known.remove(name);
            return false;
        }
        let (entries, dups, read_at) = match trusted {
            Some(k) => (k.entries.clone(), HashSet::new(), k.read_at),
            None => match self.running(name, &path_s) {
                None => {
                    known.remove(name);
                    return false;
                }
                Some(Running::NotLoaded) => return true,
                Some(Running::Entries(e, d)) => {
                    work.full = 1;
                    (e, d, Instant::now())
                }
            },
        };
        let ok = self.apply(name, &path_s, items, &want, &entries, &dups);
        if ok {
            known.insert(name.to_string(), Known { read_at, entries: want, pid, file_behind: false });
        } else {
            known.remove(name);
        }
        ok
    }

    /// Puts one entry into the running copy now; the file is written at the next `sync`. `false`: the running copy
    /// is not known (first use, after a reload, time for a full read) or refused the entry, and the caller syncs.
    pub fn add(&self, name: &str, key: &str, value: &str) -> bool {
        let pid = self.socket.pid();
        let mut known = self.known.lock().unwrap_or_else(|e| e.into_inner());
        let Some(k) = known.get_mut(name).filter(|k| pid.is_some() && k.pid == pid && k.read_at.elapsed() < FULL_READ_EVERY) else { return false };
        let op = match k.entries.get(key) {
            Some(cur) if cur == value => return true,
            Some(_) => "set",
            None => "add",
        };
        match self.change(op, &self.path(name).to_string_lossy(), key, Some(value)) {
            Ok(()) => {
                k.entries.insert(key.to_string(), value.to_string());
                k.file_behind = true;
                true
            }
            Err(e) => {
                eprintln!("serverperimeter: {name} {op} {key}: {e}");
                known.remove(name);
                false
            }
        }
    }

    fn apply(&self, name: &str, path: &str, items: &Items, want: &HashMap<String, String>, entries: &HashMap<String, String>, dups: &HashSet<String>) -> bool {
        if items.is_empty() && !entries.is_empty() {
            // emptying a map is one command, not thousands of single deletions
            return match self.socket.quiet(&format!("clear map {path}")) {
                Some(out) if out.is_empty() => true,
                other => {
                    eprintln!("serverperimeter: {name} clear: {}", other.unwrap_or_default());
                    false
                }
            };
        }
        let gone: Vec<&String> = entries.keys().filter(|k| !want.contains_key(*k) || dups.contains(*k)).collect();
        if gone.len().saturating_mul(entries.len()) > LOOKS {
            if let Some(ok) = self.reload(name, path, items, want) {
                return ok;
            }
        }
        let mut ok = self.bundle(name, gone.iter().map(|k| format!("del map {path} {}", escape(k))), (LOOKS_AT_ONCE / entries.len().max(1)).max(1));
        let gone: HashSet<&String> = gone.into_iter().collect();
        let mut seen = HashSet::new();
        let (mut set, mut add) = (Vec::new(), Vec::new());
        for (k, _) in items.iter().filter(|(k, _)| seen.insert(k.as_str())) {
            let v = &want[k];
            match entries.get(k).filter(|_| !gone.contains(k)) {
                None => add.push(format!("add map {path} {} {}", escape(k), escape(v))),
                Some(cur) if cur != v => set.push(format!("set map {path} {} {}", escape(k), escape(v))),
                Some(_) => {}
            }
        }
        ok &= self.bundle(name, set.into_iter(), (LOOKS_AT_ONCE / entries.len().max(1)).max(1));
        ok & self.bundle(name, add.into_iter(), usize::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command, Stdio};

    #[test]
    fn arguments_cannot_start_a_second_command() {
        assert_eq!(escape("a b;c\\d\t<<"), "a\\ b\\;c\\\\d\\\t\\<\\<");
        assert_eq!(escape("203.0.113.5"), "203.0.113.5");
        assert!(Socket("/nonexistent".into()).command("show info\nshutdown").is_err());
    }

    struct Proxy {
        child: Child,
        dir: PathBuf,
    }

    impl Drop for Proxy {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// A private HAProxy with one map and its own admin socket; `None` where no HAProxy is installed.
    fn proxy(tag: &str, first: &str) -> Option<(Proxy, Maps)> {
        let bin = ["/usr/sbin/haproxy", "/usr/local/sbin/haproxy"].into_iter().find(|p| Path::new(p).exists())?;
        let dir = std::env::temp_dir().join(format!("gw-maps-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ban.map"), first).unwrap();
        let cfg = format!(
            "global\n    stats socket {d}/admin.sock mode 600 level admin\ndefaults\n    mode http\n    timeout connect 1s\n    timeout client 1s\n    timeout server 1s\nfrontend t\n    bind unix@{d}/fe.sock\n    http-request deny if {{ src,map_ip({d}/ban.map) -m found }}\n",
            d = dir.display()
        );
        std::fs::write(dir.join("h.cfg"), cfg).unwrap();
        let child = Command::new(bin).args(["-db", "-f"]).arg(dir.join("h.cfg")).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let maps = Maps::new(dir.clone(), dir.join("admin.sock"));
        let up = (0..100).any(|_| {
            std::thread::sleep(Duration::from_millis(50));
            maps.socket.command("show info").is_ok()
        });
        assert!(up, "the private HAProxy did not start");
        Some((Proxy { child, dir }, maps))
    }

    fn items(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn live(m: &Maps) -> Vec<(String, String)> {
        let out = m.socket.command(&format!("show map {}", m.path("ban").display())).unwrap();
        let mut v: Vec<(String, String)> = out.lines().filter_map(|l| { let mut p = l.splitn(3, ' '); p.next()?; Some((p.next()?.to_string(), p.next().unwrap_or("").to_string())) }).collect();
        v.sort();
        v
    }

    #[test]
    fn file_and_running_copy_follow_the_wanted_list() {
        let Some((_p, m)) = proxy("sync", "203.0.113.1 id1\n203.0.113.2 id2\n") else { return };
        let want = items(&[("203.0.113.2", "id9"), ("198.51.100.0/24", "id3"), ("2001:db8::/32", "id4")]);
        assert!(m.sync("ban", &want));
        let mut sorted = want.clone();
        sorted.sort();
        assert_eq!(live(&m), sorted, "one removed, one changed, two added");
        assert_eq!(std::fs::read_to_string(m.path("ban")).unwrap(), "203.0.113.2 id9\n198.51.100.0/24 id3\n2001:db8::/32 id4\n");

        // someone changes the running copy behind our back: the known state is trusted, so nothing is repaired yet
        m.socket.command(&format!("del map {} 203.0.113.2", m.path("ban").display())).unwrap();
        assert!(m.sync("ban", &want));
        assert_eq!(live(&m).len(), 2);
        // a different wanted list is applied as a difference against the known state
        let next = items(&[("203.0.113.2", "id9"), ("198.51.100.0/24", "id3")]);
        assert!(m.sync("ban", &next));
        assert_eq!(live(&m), items(&[("198.51.100.0/24", "id3")]), "the difference was applied; the outside deletion is not noticed before the next full read");

        assert!(m.sync("ban", &[]));
        assert_eq!(live(&m), Vec::new());
        assert_eq!(std::fs::read_to_string(m.path("ban")).unwrap(), "");
    }

    #[test]
    fn what_cannot_be_applied_is_reported() {
        let Some((_p, m)) = proxy("fail", "") else { return };
        assert!(!m.sync("ban", &items(&[("not-an-address", "id1")])), "HAProxy refuses the key");
        assert_eq!(std::fs::read_to_string(m.path("ban")).unwrap(), "not-an-address id1\n", "the file is written all the same");
        assert!(m.sync("ban", &items(&[("203.0.113.9", "a b;c")])), "after a failure the running copy is read again");
        assert_eq!(live(&m), items(&[("203.0.113.9", "a b;c")]), "blanks and ; arrive as part of the value");
        assert!(!m.sync("wl", &items(&[("203.0.113.9", "x")])), "a map HAProxy has not loaded");
        assert!(m.sync("bot_ua", &items(&[("x", "y")])), "an optional map may be missing");
        assert!(!Maps::new(m.dir.clone(), "/nonexistent.sock".into()).sync("ban", &items(&[("203.0.113.1", "x")])));
    }

    #[test]
    fn a_long_list_changes_in_moments() {
        let Some((_p, m)) = proxy("long", "") else { return };
        let list = |from: u32, n: u32| (from..from + n).map(|i| (std::net::Ipv4Addr::from(0x0b00_0000 + i).to_string(), "abuse".to_string())).collect::<Vec<_>>();
        let timed = |what: &str, want: &[(String, String)], most: f64| {
            let t = Instant::now();
            assert!(m.sync("ban", want), "{what}");
            let took = t.elapsed().as_secs_f64();
            println!("{what}: {took:.2} s");
            assert_eq!(live(&m).len(), want.len(), "{what}");
            assert!(took < most, "{what}: {took:.1} s");
        };
        timed("100,000 new ones", &list(0, 100_000), 15.0);
        timed("500 new ones, 10 gone", &list(10, 100_490), 5.0);
        timed("90,000 gone, 5,000 new", &list(90_010, 15_490), 5.0);
        let mut sorted = list(90_010, 15_490);
        sorted.sort();
        assert_eq!(live(&m), sorted);
        timed("all others", &list(500_000, 60_000), 10.0);
    }

    #[test]
    fn a_refused_entry_does_not_keep_the_others_out() {
        let Some((_p, m)) = proxy("others", "") else { return };
        assert!(!m.sync("ban", &items(&[("203.0.113.1", "a"), ("no-address", "b"), ("203.0.113.2", "c")])));
        assert_eq!(live(&m), items(&[("203.0.113.1", "a"), ("203.0.113.2", "c")]));
        assert!(!m.sync("ban", &items(&[("203.0.113.1", "a"), ("203.0.113.3", "x\ny")])), "a line break");
        assert_eq!(live(&m), items(&[("203.0.113.1", "a")]));
    }
}
