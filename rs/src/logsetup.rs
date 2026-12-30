//! Request log of HAProxy: a syslog input on UDP 127.0.0.1:514 that writes the log file, and daily rotation with a date
//! in the name (`serverperimeter logsetup`).
//!
//! Files of the administrator are not replaced: an existing input that already writes the log is left alone, and an
//! existing logrotate block only gets the lines the panel depends on. Every changed file is copied to
//! `<data>/backups` first.

use crate::config::Config;
use crate::webstack::{at, basename, dirname, expand, live, read, rx, syslog, which};
use regex::Regex;
use std::collections::HashSet;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;
use std::process::Command;
use std::sync::LazyLock;

const RSYSLOG: &str = "/etc/rsyslog.d/40-serverperimeter.conf";
const LOGROTATE: &str = "/etc/logrotate.d/haproxy";
const USAGE: &str = "Request log of HAProxy: a syslog input on UDP 127.0.0.1:514 that writes the log file, and daily rotation.

    serverperimeter logsetup [--root DIR]            adds what is missing
    serverperimeter logsetup remove [--root DIR]     takes the syslog file out again if it was not edited";

fn template(cfg: &Config, name: &str) -> Result<String, String> {
    let path = cfg.base.join("deploy").join(name);
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(text.replace("/var/log/haproxy.log", cfg.get("log_file")))
}

fn backup(cfg: &Config, root: &str, path: &str) -> Result<(), String> {
    let full = at(root, path);
    if !Path::new(&full).exists() {
        return Ok(());
    }
    let dir = format!("{}/backups", at(root, cfg.get("data_dir")).trim_end_matches('/'));
    let to = format!("{dir}/{}-{}-{}", basename(&dirname(path)), basename(path), jiff::Zoned::now().strftime("%Y%m%d-%H%M%S"));
    std::fs::create_dir_all(dirname(&dir))
        .and_then(|()| std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir))
        .and_then(|()| std::fs::copy(&full, &to))
        .map_err(|e| format!("{to}: {e}"))?;
    println!("the old {path} is in {to}");
    Ok(())
}

fn write(root: &str, path: &str, text: &str) -> Result<(), String> {
    let full = at(root, path);
    std::fs::create_dir_all(dirname(&full))
        .and_then(|()| std::fs::write(&full, text))
        .and_then(|()| std::fs::set_permissions(&full, std::fs::Permissions::from_mode(0o644)))
        .map_err(|e| format!("{full}: {e}"))
}

fn delete(root: &str, path: &str) -> Result<(), String> {
    let full = at(root, path);
    std::fs::remove_file(&full).map_err(|e| format!("{full}: {e}"))
}

/// Our rsyslog file. rsyslog loads a module once only, so the line that loads imudp is left out when another file has it.
fn ours(cfg: &Config, module_elsewhere: bool) -> Result<String, String> {
    static LOADS: LazyLock<Regex> = LazyLock::new(|| rx(r#"(?m)^module\(load="imudp"\)\n"#));
    let text = template(cfg, "rsyslog-serverperimeter.conf")?;
    Ok(if module_elsewhere { LOADS.replace_all(&text, "").into_owned() } else { text })
}

fn restart_rsyslog() -> bool {
    Command::new("systemctl").args(["restart", "rsyslog"]).status().is_ok_and(|s| s.success())
}

/// `Ok(false)`: something is left to do by hand; what it is was printed.
fn input(cfg: &Config, root: &str) -> Result<bool, String> {
    let (s, log) = (syslog(root, &HashSet::new()), cfg.get("log_file"));
    if s["daemon"] == "syslog-ng" {
        println!(
            "syslog-ng is in use. Add this to its configuration and restart it:\n\n\
             source s_serverperimeter {{ network(ip(\"127.0.0.1\") port(514) transport(\"udp\") so-rcvbuf(8388608)); }};\n\
             destination d_serverperimeter {{ file(\"{log}\"); }};\n\
             log {{ source(s_serverperimeter); destination(d_serverperimeter); flags(final); }};\n"
        );
        return Ok(false);
    }
    if s["daemon"] != "rsyslog" {
        println!("No rsyslog on this server, so the panel gets no requests to read. Install it and run `serverperimeter logsetup` again.");
        return Ok(false);
    }
    if let Some(file) = s["udp514"].as_str().filter(|f| *f != RSYSLOG) {
        if s["log_to"] == log {
            println!("{file} already writes the HAProxy log to {log}");
            return Ok(true);
        }
        println!("{file} already receives UDP 514 but does not write {log}. Send the local0 messages of HAProxy to that file there.");
        return Ok(false);
    }
    let text = ours(cfg, s["imudp"].as_str().is_some_and(|f| f != RSYSLOG))?;
    let old = read(root, RSYSLOG);
    if old.as_deref() == Some(text.as_str()) {
        return Ok(true);
    }
    backup(cfg, root, RSYSLOG)?;
    write(root, RSYSLOG, &text)?;
    if live(root) {
        let daemon = which(root, "rsyslogd").unwrap_or_else(|| "rsyslogd".into());
        let refused = match Command::new(&daemon).arg("-N1").output() {
            Ok(r) if r.status.success() => None,
            Ok(r) => Some(format!("{}{}", String::from_utf8_lossy(&r.stdout), String::from_utf8_lossy(&r.stderr))),
            Err(e) => Some(format!("{daemon}: {e}")),
        };
        if let Some(why) = refused {
            match &old {
                Some(old) => write(root, RSYSLOG, old)?,
                None => delete(root, RSYSLOG)?,
            }
            println!("rsyslogd -N1 rejected {RSYSLOG}, it was taken out again:\n{}", why.trim());
            return Ok(false);
        }
        if !restart_rsyslog() {
            println!("rsyslog did not restart: journalctl -u rsyslog -n 20");
            return Ok(false);
        }
    }
    println!("wrote {RSYSLOG}");
    Ok(true)
}

/// The panel finds rotated logs by the date in their name and reads them compressed: `delaycompress`, `nodateext` and
/// `nocompress` go, `dateext` and `compress` are added where neither the block nor logrotate.conf sets them.
fn rotated_body(body: &str, main: &str) -> String {
    static AGAINST: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^[ \t]*(delaycompress|nodateext|nocompress)[ \t]*\n"));
    let on = |text: &str, word: &str| rx(&format!(r"(?m)^\s*{word}\b")).is_match(text);
    let mut new = AGAINST.replace_all(body, "").into_owned();
    for word in ["dateext", "compress"] {
        if !on(&new, word) && ((new != body && !body.contains(word)) || !on(main, word)) {
            new = format!("\n    {word}{new}");
        }
    }
    new
}

fn rotation(cfg: &Config, root: &str) -> Result<(), String> {
    static BLOCK: LazyLock<Regex> = LazyLock::new(|| rx(r"\{[^}]*\}"));
    let log = cfg.get("log_file");
    let main = read(root, "/etc/logrotate.conf").unwrap_or_default();
    let main = BLOCK.replace_all(&main, "");
    let of_log = rx(&format!(r"(?ms)^[^\n#{{]*{}\b[^{{]*\{{(.*?)^\s*\}}", regex::escape(log)));
    for path in expand(root, "/etc/logrotate.d/*") {
        let text = read(root, &path).unwrap_or_default();
        let Some(body) = of_log.captures(&text).and_then(|m| m.get(1)) else { continue };
        let new = rotated_body(body.as_str(), &main);
        if new == body.as_str() {
            println!("{path} already rotates {log}");
            return Ok(());
        }
        backup(cfg, root, &path)?;
        write(root, &path, &format!("{}{new}{}", &text[..body.start()], &text[body.end()..]))?;
        println!("adapted {path}: rotated logs are compressed at once and carry their date, so the panel can search them");
        return Ok(());
    }
    write(root, LOGROTATE, &template(cfg, "logrotate-haproxy")?)?;
    println!("wrote {LOGROTATE}");
    Ok(())
}

fn remove(cfg: &Config, root: &str) -> Result<(), String> {
    let Some(old) = read(root, RSYSLOG) else { return Ok(()) };
    if old != ours(cfg, false)? && old != ours(cfg, true)? {
        println!("{RSYSLOG} was edited and stays");
        return Ok(());
    }
    delete(root, RSYSLOG)?;
    if live(root) && !restart_rsyslog() {
        println!("rsyslog did not restart: journalctl -u rsyslog -n 20");
    }
    println!("removed {RSYSLOG}");
    Ok(())
}

/// `serverperimeter logsetup [add|remove] [--root DIR]`; `args`: what follows the first word. Returns the exit status: 1
/// when a step is left to do by hand.
pub fn command(cfg: &Config, args: &[String]) -> i32 {
    let (mut root, mut word) = ("/", None);
    let mut it = args.iter().map(String::as_str);
    while let Some(a) = it.next() {
        let dir = if a == "--root" { it.next() } else { a.strip_prefix("--root=") };
        match (a, dir) {
            ("-h" | "--help", _) => {
                println!("{USAGE}");
                return 0;
            }
            (_, Some(dir)) => root = dir,
            ("add" | "remove", _) if word.is_none() => word = Some(a),
            _ => {
                eprintln!("{USAGE}");
                return 2;
            }
        }
    }
    let done = if word == Some("remove") { remove(cfg, root).map(|()| true) } else { rotation(cfg, root).and_then(|()| input(cfg, root)) };
    match done {
        Ok(done) => i32::from(!done),
        Err(e) => {
            eprintln!("serverperimeter logsetup: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tree(Config, String);

    impl Tree {
        fn new(fixture: &str) -> Tree {
            let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
            let root = std::env::temp_dir().join(format!("gw-logsetup-{fixture}-{:?}-{}", std::thread::current().id(), std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            assert!(Command::new("cp").arg("-a").arg(repo.join("tests/fixtures/webstack").join(fixture)).arg(&root).status().unwrap().success());
            Tree(Config::load(repo).unwrap(), root.to_string_lossy().into_owned())
        }

        fn run(&self, word: &str) -> i32 {
            command(&self.0, &[word.to_string(), "--root".into(), self.1.clone()])
        }

        fn get(&self, path: &str) -> Option<String> {
            read(&self.1, path)
        }

        fn backups(&self) -> usize {
            std::fs::read_dir(format!("{}/backups", at(&self.1, self.0.get("data_dir")))).map_or(0, Iterator::count)
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }

    #[test]
    fn debian() {
        let t = Tree::new("debian-apache");
        assert_eq!(t.run("add"), 0);
        assert!(t.get(RSYSLOG).unwrap().contains("module(load=\"imudp\")"));
        let rotate = t.get(LOGROTATE).unwrap();
        assert!(rotate.contains("\n    dateext\n") && !rotate.contains("delaycompress") && rotate.contains("rsyslog-rotate"), "{rotate}");
        assert_eq!(t.backups(), 1);
        assert_eq!((t.run("add"), t.backups(), t.get(LOGROTATE).unwrap()), (0, 1, rotate), "a second run changes nothing");
        assert_eq!((t.run("remove"), t.get(RSYSLOG)), (0, None));
        write(&t.1, RSYSLOG, "# mine\n").unwrap();
        assert_eq!((t.run("remove"), t.get(RSYSLOG).as_deref()), (0, Some("# mine\n")), "an edited file stays");
    }

    #[test]
    fn rhel_sets_the_date_for_all_and_loads_the_module() {
        let t = Tree::new("rhel-apache");
        let before = t.get(LOGROTATE);
        assert_eq!((t.run("add"), t.get(LOGROTATE)), (0, before));
        let conf = t.get(RSYSLOG).unwrap();
        assert!(!conf.contains("module(") && conf.contains("port=\"514\""));
        assert_eq!((t.run("remove"), t.get(RSYSLOG)), (0, None));
    }

    #[test]
    fn an_input_that_is_there_stays() {
        let t = Tree::new("rhel-apache");
        let conf = |log: &str| format!("module(load=\"imudp\")\ninput(type=\"imudp\" address=\"127.0.0.1\" port=\"514\" ruleset=\"h\")\nruleset(name=\"h\") {{ action(type=\"omfile\" file=\"{log}\") }}\n");
        write(&t.1, "/etc/rsyslog.d/haproxy.conf", &conf(t.0.get("log_file"))).unwrap();
        assert_eq!((t.run("add"), t.get(RSYSLOG)), (0, None));
        write(&t.1, "/etc/rsyslog.d/haproxy.conf", &conf("/var/log/other.log")).unwrap();
        assert_eq!((t.run("add"), t.get(RSYSLOG)), (1, None));
    }

    #[test]
    fn other_daemons_and_wrong_words() {
        let t = Tree::new("nginx");
        assert_eq!(t.run("add"), 1, "no rsyslog");
        assert_eq!((t.run("drop"), command(&t.0, &["--root".into()])), (2, 2));
    }
}
