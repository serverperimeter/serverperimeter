//! Puts HAProxy in front of a web server that holds ports 80 and 443 itself (`serverperimeter front …`).
//!
//! What `plan` prints and what `apply` does come from the same list (`front_plan`). Before the first change every site
//! is requested once, and a backup directory with a complete rollback.sh exists; the script is written again before
//! each further change, so it can undo a switch that stopped anywhere. It needs neither this program nor its settings.
//! A step that fails, a site that answers differently, SIGINT, SIGTERM and a panic all lead to the rollback.

use crate::config::Config;
use crate::front_plan::{self as planned, cmd, quote, rebuild, shown, Cmd, Kind, Plan, Ports, Situation, CERTBOT, GUARD, TIMER};
use crate::{certsync, snippet};
use crate::webstack::{self as ws, rx, Parsed};
use regex::Regex;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

const USAGE: &str = "\
usage: serverperimeter front [-h] [--root ROOT] [--data DATA] [--without-haproxy] {plan,state,check,apply,rollback} [stamp]

Puts HAProxy in front of a web server that holds ports 80 and 443 itself.

    front plan                 prints what would be done on this server; writes nothing
    front state                one word: fronted, web, empty or other (who holds ports 80 and 443)
    front check                the reasons `apply` would refuse, nothing if there are none
                               (--without-haproxy: HAProxy will be installed first)
    front apply                does it: backups, a check before every restart, a test of every site, rollback on failure
    front rollback [stamp]     puts the files of the last (or the named) switch back

Options: --root DIR   all files below DIR, no command is run (tests)
         --data DIR   where the backups go (default: data_dir of the panel)

`plan` and `apply` use the same list of changes, so the plan shows what will really happen. Backups are kept in
<data>/backups/front-<stamp>/ together with rollback.sh, which works without the panel.";

/// The system's program directories. A timer, cron or `su` may start us without the sbin ones.
pub const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const UTC: &str = "/etc/systemd/system/haproxy.service.d/serverperimeter-utc.conf";
/// how long a port or a site gets to come up after a restart
const HEAL: Duration = Duration::from_secs(20);

// ---------------- messages ----------------

/// Text for the screen. A terminal that is gone must not stop anything half way.
pub fn print(text: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(&ws::encode(text)).and_then(|()| out.write_all(b"\n")).and_then(|()| out.flush());
}

/// Progress on the screen and, once there is a backup directory, in its log.txt.
#[derive(Clone, Default)]
struct Log {
    path: Option<String>,
}

impl Log {
    fn say(&self, text: &str) {
        print(text);
        if let Some(p) = &self.path {
            let _ = std::fs::OpenOptions::new().create(true).append(true).open(p).and_then(|mut f| f.write_all(&ws::encode(&format!("{text}\n"))));
        }
    }
}

fn list(rows: &[String]) -> String {
    rows.iter().map(|r| format!(" - {r}")).collect::<Vec<_>>().join("\n")
}

// ---------------- signals and commands ----------------

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn note_signal(_: libc::c_int) {
    INTERRUPTED.store(true, Ordering::SeqCst);
}

/// From here on a signal ends nothing by itself: SIGHUP (the SSH session may end) is ignored, the others are noted for
/// `go_on`. Started programs get the default handling back.
pub fn hold_signals() {
    let handler = note_signal as extern "C" fn(libc::c_int);
    // SAFETY: the handler only stores into an atomic, which is allowed at any moment
    unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        for s in [libc::SIGINT, libc::SIGTERM, libc::SIGQUIT] {
            libc::signal(s, handler as libc::sighandler_t);
        }
    }
}

fn go_on() -> Result<(), String> {
    if INTERRUPTED.load(Ordering::SeqCst) { Err("interrupted".into()) } else { Ok(()) }
}

struct Ran {
    code: i32,
    text: String,
}

/// Runs a command to its end and returns what it printed. It has a process group of its own: Ctrl-C reaches only this
/// program, which stops between two commands and so always knows what was done.
fn capture(c: &[String]) -> Result<Ran, String> {
    let fail = |e: std::io::Error| format!("{}: {e}", c[0]);
    let (mut from, to) = std::io::pipe().map_err(fail)?;
    // the command holds the writing ends; it has to be gone before the output can end
    let mut child = {
        let err = to.try_clone().map_err(fail)?;
        Command::new(&c[0]).args(&c[1..]).stdin(Stdio::null()).stdout(to).stderr(err).process_group(0).spawn().map_err(fail)?
    };
    let mut text = Vec::new();
    let read = from.read_to_end(&mut text);
    let status = child.wait().map_err(fail)?;
    read.map_err(fail)?;
    Ok(Ran { code: status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0)), text: String::from_utf8_lossy(&text).trim_end().to_string() })
}

/// Shows a command and runs it; its exit status. Below another root nothing is run.
fn attempt(log: &Log, c: &[String], root: &str) -> Result<Ran, String> {
    go_on()?;
    log.say(&format!("   $ {}", shown(c)));
    if ws::live(root) { capture(c) } else { Ok(Ran { code: 0, text: String::new() }) }
}

/// A command that must succeed; its output is shown only if it does not.
fn run(log: &Log, c: &[String], root: &str) -> Result<(), String> {
    let r = attempt(log, c, root)?;
    if r.code == 0 {
        return Ok(());
    }
    let text = r.text.trim();
    let from = text.char_indices().rev().nth(2999).map_or(0, |(i, _)| i);
    Err(format!("{} failed ({}):\n{}", shown(c), r.code, &text[from..]))
}

// ---------------- files ----------------

fn new_file(path: &str, mode: u32) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(mode).open(path)
}

/// Replaces a file in one step and keeps its owner and mode. A symbolic link stays one; its target is written.
fn write(root: &str, path: &str, text: &str) -> Result<(), String> {
    let full = ws::at(root, &ws::real(root, path));
    let tmp = format!("{full}.serverperimeter-tmp");
    let put = || -> std::io::Result<()> {
        std::fs::create_dir_all(ws::dirname(&full))?;
        let mut f = new_file(&tmp, 0o600)?;
        f.write_all(&ws::encode(text))?;
        let mode = match std::fs::metadata(&full) {
            Ok(st) => {
                std::os::unix::fs::fchown(&f, Some(st.uid()), Some(st.gid()))?;
                st.mode() & 0o7777
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0o644,
            Err(e) => return Err(e),
        };
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
        std::fs::rename(&tmp, &full)
    };
    put().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{path}: {e}")
    })
}

/// A copy with the same owner, mode and time.
fn copy(from: &str, to: &str) -> Result<(), String> {
    let all = || -> std::io::Result<()> {
        let (mut src, mut dst) = (std::fs::File::open(from)?, new_file(to, 0o600)?);
        let st = src.metadata()?;
        std::io::copy(&mut src, &mut dst)?;
        std::os::unix::fs::fchown(&dst, Some(st.uid()), Some(st.gid()))?;
        dst.set_permissions(std::fs::Permissions::from_mode(st.mode() & 0o7777))?;
        dst.set_modified(st.modified()?)?;
        dst.sync_all()
    };
    all().map_err(|e| format!("{from}: {e}"))
}

fn private_dir(path: &str) -> Result<(), String> {
    std::fs::DirBuilder::new().mode(0o700).create(path).map_err(|e| format!("{path}: {e}"))
}

// ---------------- backup and rollback ----------------

/// `front-<stamp>/files/<n>` and rollback.sh. The script is complete before the first change and is written again
/// before each further one.
struct Backup<'a> {
    dir: String,
    root: &'a str,
    plan: &'a Plan<'a>,
    /// HAProxy ran before
    active: bool,
    /// (path, its name in files/)
    saved: Vec<(String, String)>,
    made: Vec<String>,
    undo: Vec<Cmd>,
}

impl<'a> Backup<'a> {
    fn new(data: &str, root: &'a str, plan: &'a Plan<'a>, active: bool) -> Result<Backup<'a>, String> {
        let base = format!("{}/backups", ws::at(root, data));
        std::fs::create_dir_all(&base).map_err(|e| format!("{base}: {e}"))?;
        let dir = format!("{base}/front-{}", jiff::Zoned::now().strftime("%Y%m%d-%H%M%S"));
        private_dir(&dir)?;
        private_dir(&format!("{dir}/files"))?;
        let b = Backup { dir, root, plan, active, saved: Vec::new(), made: Vec::new(), undo: Vec::new() };
        b.write()?;
        Ok(b)
    }

    /// Has to be called before a file is changed or created.
    fn keep(&mut self, path: &str) -> Result<(), String> {
        if self.made.iter().any(|p| p == path) || self.saved.iter().any(|(p, _)| p == path) {
            return Ok(());
        }
        if ws::exists(self.root, path) {
            let name = format!("{:02}-{}", self.saved.len() + 1, ws::basename(path));
            copy(&ws::at(self.root, &ws::real(self.root, path)), &format!("{}/files/{name}", self.dir))?;
            self.saved.push((path.to_string(), name));
        } else {
            self.made.push(path.to_string());
        }
        self.write()
    }

    /// Remembers the files as the switch left them, so that a rollback can name the ones edited later.
    fn applied(&self) -> Result<(), String> {
        let dir = format!("{}/applied", self.dir);
        private_dir(&dir)?;
        self.saved.iter().try_for_each(|(path, name)| copy(&ws::at(self.root, &ws::real(self.root, path)), &format!("{dir}/{name}")))
    }

    fn did(&mut self, undo: Cmd) -> Result<(), String> {
        self.undo.insert(0, undo);
        self.write()
    }

    fn script(&self) -> String {
        let live = ws::live(self.root);
        let run = |c: &[String]| if live { shown(c) } else { format!("# not run below --root: {}", shown(c)) };
        let at = |p: &str| quote(&ws::at(self.root, p));
        let made = |unit: &str| self.made.iter().any(|p| p.contains(unit));
        let mut out = vec![
            HEAD.replace("@NAME@", ws::basename(&self.dir)),
            run(&cmd(&["systemctl", "stop", "haproxy"])),
        ];
        if made(TIMER) {
            out.push(run(&cmd(&["systemctl", "disable", "--now", &format!("{TIMER}.timer")])));
        }
        if made(GUARD) {
            out.push(run(&cmd(&["systemctl", "disable", "--now", &format!("{GUARD}.service")])));
        }
        for (path, name) in &self.saved {
            let merge = if path != CERTBOT && self.plan.files.contains_key(path) { " merge" } else { "" };
            out.push(format!("put_back {} {}{merge}", quote(name), at(path)));
        }
        out.extend(self.made.iter().map(|p| format!("take_out {}", at(p))));
        out.extend(self.late_sites());
        out.extend(self.undo.iter().map(|c| run(c)));
        if self.plan.kind.cpanel() && !self.undo.is_empty() {
            out.push(run(&rebuild()));
        }
        out.push(run(&cmd(&["systemctl", "daemon-reload"])));
        out.push(run(&self.plan.restart) + if live { " || rc=1" } else { "" });
        out.push(run(&cmd(&["systemctl", if self.active { "start" } else { "disable" }, "haproxy"])));
        out.push(TAIL.into());
        out.join("\n")
    }

    /// Sites added after the switch sit in files of their own, on the internal ports, and no backup knows them.
    /// Without this step nginx would not start under SELinux (the ports lose their label) and Apache would not serve them.
    fn late_sites(&self) -> Vec<String> {
        let Ports { http, https } = self.plan.new;
        let moves = self.plan.new.moves();
        let (dirs, find, sed): (&[&str], String, Vec<String>) = match self.plan.kind {
            Kind::Nginx => {
                let mut sed: Vec<String> = moves.iter().map(|(old, new)| format!(r"s/(listen[[:space:]]+)127\.0\.0\.1:{new}\b/\1{old}/")).collect();
                sed.extend(moves.iter().map(|(old, new)| format!(r"s/(listen[[:space:]]+)\[::1\]:{new}\b/\1[::]:{old}/")));
                sed.push(r"s/\$(serverperimeter_port\b|\{serverperimeter_port\})/$server_port/g".into());
                (&["/etc/nginx"], format!(r"listen[[:space:]]+(127\.0\.0\.1|\[::1\]):({http}|{https})"), sed)
            }
            Kind::Apache => (
                &["/etc/apache2", "/etc/httpd"],
                format!(r"<[[:space:]]*VirtualHost[^>]*:({http}|{https})\b"),
                moves.iter().map(|(old, new)| format!(r"/<[[:space:]]*VirtualHost/ s/:{new}\b/:{old}/g")).collect(),
            ),
            // OpenLiteSpeed keeps listeners in its main file; cPanel writes its sites itself
            Kind::OpenLiteSpeed | Kind::CpanelApache | Kind::CpanelLiteSpeed => return Vec::new(),
        };
        let dirs: Vec<String> = dirs.iter().map(|d| quote(&ws::at(self.root, d))).collect();
        let sed: Vec<String> = sed.iter().map(|s| format!("-e {}", quote(s))).collect();
        vec![
            "# sites added after the switch: back to ports 80 and 443".into(),
            format!("grep -rlsE {} {} 2>/dev/null | while IFS= read -r f; do", quote(&find), dirs.join(" ")),
            "    cp -p \"$f\" \"$N/late-$(basename \"$f\")\"".into(),
            format!("    sed -i -E {} \"$f\" || touch \"$N/failed\"", sed.join(" ")),
            "    echo \"$f: added after the switch, moved back to ports 80 and 443\"".into(),
            "done".into(),
            "[ ! -e \"$N/failed\" ] || rc=1".into(),
        ]
    }

    fn write(&self) -> Result<(), String> {
        let path = format!("{}/rollback.sh", self.dir);
        let tmp = format!("{path}.tmp");
        let put = || -> std::io::Result<()> {
            let mut f = new_file(&tmp, 0o700)?;
            f.write_all(self.script().as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, &path)
        };
        put().map_err(|e| format!("{path}: {e}"))
    }
}

/// `merge`: a web server file edited since the switch (a site was added) loses our changes only; the rest stays.
const HEAD: &str = r##"#!/bin/bash
# Undoes `serverperimeter front apply` of @NAME@. Files changed since then are kept in replaced-<time>/.
set -u
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
B=$(cd "$(dirname "$0")" && pwd)
N=$B/replaced-$(date +%Y%m%d-%H%M%S); mkdir -p "$N"
rc=0
put_back() {
    if [ -e "$2" ]; then
        cp -p "$2" "$N/$1"
        if [ -e "$B/applied/$1" ] && ! cmp -s "$2" "$B/applied/$1"; then
            if [ "${3:-}" = merge ] && command -v diff3 >/dev/null && diff3 -m "$2" "$B/applied/$1" "$B/files/$1" >"$N/$1.merged" 2>/dev/null; then
                cat "$N/$1.merged" >"$2" || rc=1
                echo "$2 was changed after the switch; those changes were kept (the version before the rollback is $N/$1)"
                return
            fi
            echo "$2 was changed after the switch; that version is now $N/$1"
        fi
    fi
    cp -p "$B/files/$1" "$2" || rc=1
}
take_out() { if [ -e "$1" ]; then mv -f "$1" "$N/" || rc=1; fi; }
"##;

const TAIL: &str = r##"touch "$B/rolled-back"
[ $rc = 0 ] && echo "The previous state is back." || echo "Some steps failed; the saved files are in $B/files." >&2
exit $rc
"##;

/// Runs rollback.sh to its end, whatever happens to the terminal; its exit status.
fn run_rollback(log: &Log, dir: &str) -> i32 {
    hold_signals();
    match capture(&cmd(&["bash", &format!("{dir}/rollback.sh")])) {
        Ok(r) => {
            log.say(&r.text);
            r.code
        }
        Err(e) => {
            log.say(&format!("rollback.sh could not be run: {e}\nRun it by hand: bash {dir}/rollback.sh"));
            1
        }
    }
}

fn rollback(data: &str, root: &str, stamp: Option<&str>) -> Result<i32, String> {
    let base = format!("{}/backups", ws::at(root, data));
    let names = std::fs::read_dir(&base).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok());
    let has = |name: &str, file: &str| Path::new(&format!("{base}/{name}/{file}")).exists();
    let wanted = stamp.map(|s| if s.starts_with("front-") { s.to_string() } else { format!("front-{s}") });
    let last = names
        .filter(|n| n.starts_with("front-") && has(n, "rollback.sh"))
        .filter(|n| wanted.as_ref().map_or_else(|| !has(n, "rolled-back"), |w| n == w))
        .max()
        .ok_or_else(|| format!("no switch to undo in {base}"))?;
    let log = Log::default();
    log.say(&format!("Undoing {last}"));
    Ok(run_rollback(&log, &format!("{base}/{last}")))
}

// ---------------- requests ----------------

#[derive(Debug, Clone, PartialEq)]
struct Target {
    ip: IpAddr,
    port: u16,
    tls: bool,
    host: String,
}

#[derive(Debug, Clone, PartialEq)]
struct Answer {
    status: u16,
    location: String,
    cert: Option<String>,
}

/// Every certificate is accepted: the question is whether the same one is shown before and after, not whether a
/// browser would like it.
#[derive(Debug)]
struct AnyCertificate(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(&self, _: &CertificateDer, _: &[CertificateDer], _: &ServerName, _: &[u8], _: UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer, _: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer, _: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Without resumption: a resumed connection repeats the certificate of the first one.
fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut c = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    c.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(c))
}

/// The common name in a certificate, or its serial number.
fn cert_name(der: &[u8]) -> Option<String> {
    let (_, c) = x509_parser::parse_x509_certificate(der).ok()?;
    let name = c.subject().iter_common_name().next().map(|a| a.as_str().map_or_else(|_| String::from_utf8_lossy(a.attr_value().data).into_owned(), str::to_string));
    Some(name.unwrap_or_else(|| format!("serial {:x}", c.tbs_certificate.serial)))
}

/// Status and Location of the answer in `from`, without its body.
fn answer(from: impl Read) -> Option<(u16, String)> {
    let mut lines = BufReader::new(from.take(256 * 1024));
    loop {
        let (mut status, mut location) = (None, None);
        loop {
            let mut l = Vec::new();
            lines.read_until(b'\n', &mut l).ok()?;
            // the end of the answer before the empty line
            if l.pop() != Some(b'\n') {
                return None;
            }
            let l = String::from_utf8_lossy(&l);
            let l = l.trim_end();
            if status.is_none() {
                let mut words = l.split_whitespace();
                words.next().filter(|w| w.starts_with("HTTP/"))?;
                status = Some(words.next()?.parse::<u16>().ok()?);
            } else if l.is_empty() {
                break;
            } else if let Some((k, v)) = l.split_once(':') {
                if location.is_none() && k.eq_ignore_ascii_case("location") {
                    location = Some(v.trim().to_string());
                }
            }
        }
        // 100 Continue and 103 Early Hints come before the real answer
        match status? {
            100..=199 => {}
            s => return Some((s, location.unwrap_or_default())),
        }
    }
}

/// One `GET /`; `None` if the server did not answer.
fn probe(t: &Target, tls: &Arc<rustls::ClientConfig>) -> Option<Answer> {
    let mut tcp = TcpStream::connect_timeout(&(t.ip, t.port).into(), Duration::from_secs(10)).ok()?;
    tcp.set_read_timeout(Some(Duration::from_secs(30))).ok()?;
    tcp.set_write_timeout(Some(Duration::from_secs(30))).ok()?;
    let request = format!("GET / HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\nUser-Agent: ServerPerimeter-check\r\nAccept: */*\r\nConnection: close\r\n\r\n", t.host);
    if !t.tls {
        tcp.write_all(request.as_bytes()).ok()?;
        let (status, location) = answer(tcp)?;
        return Some(Answer { status, location, cert: None });
    }
    let mut c = rustls::ClientConnection::new(tls.clone(), ServerName::try_from(t.host.clone()).ok()?).ok()?;
    while c.is_handshaking() {
        c.complete_io(&mut tcp).ok()?;
    }
    let cert = cert_name(c.peer_certificates()?.first()?)?;
    let mut s = rustls::StreamOwned::new(c, tcp);
    s.write_all(request.as_bytes()).ok()?;
    let (status, location) = answer(s)?;
    Some(Answer { status, location, cert: Some(cert) })
}

/// Every host name on every port the web server holds now.
fn targets(d: &Value, parsed: &Parsed) -> Vec<Target> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for v in &parsed.vhosts {
        let ip = v.listen.iter().find_map(|x| x.addr.parse::<std::net::Ipv4Addr>().ok()).unwrap_or(std::net::Ipv4Addr::LOCALHOST);
        for n in v.names.iter().filter(|n| !n.contains('*')) {
            for port in [80, 443] {
                if !d["ports"][port.to_string()].is_null() && seen.insert((port, n)) {
                    out.push(Target { ip: ip.into(), port, tls: port == 443, host: n.clone() });
                }
            }
        }
    }
    out
}

/// The answers, in the order of the targets; eight at a time.
fn probe_all(rows: &[&Target]) -> Result<Vec<Option<Answer>>, String> {
    let (tls, next) = (tls_config()?, AtomicUsize::new(0));
    let work = || {
        let mut got = Vec::new();
        while let Some((i, t)) = Some(next.fetch_add(1, Ordering::Relaxed)).and_then(|i| Some((i, rows.get(i)?))) {
            got.push((i, probe(t, &tls)));
        }
        got
    };
    let mut out = vec![None; rows.len()];
    std::thread::scope(|s| {
        let threads: Vec<_> = (0..rows.len().min(8)).map(|_| s.spawn(work)).collect();
        for t in threads {
            for (i, a) in t.join().map_err(|_| "a request thread stopped")? {
                out[i] = a;
            }
        }
        Ok(out)
    })
}

/// What is wrong with the answer after the switch.
fn differs(old: &Answer, now: Option<&Answer>, new: Ports) -> Option<String> {
    static PORT: LazyLock<Regex> = LazyLock::new(|| rx(r"^https?://[^/]*:(\d+)(?:/|$)"));
    let Some(now) = now else { return Some("no answer".into()) };
    if now.status != old.status {
        return Some(format!("status {} instead of {}", now.status, old.status));
    }
    if now.cert != old.cert {
        let name = |c: &Option<String>| c.clone().unwrap_or_else(|| "none".into());
        return Some(format!("certificate {} instead of {}", name(&now.cert), name(&old.cert)));
    }
    let port: Option<u16> = PORT.captures(&now.location).and_then(|m| m[1].parse().ok());
    if port.is_some_and(|p| p == new.http || p == new.https) && now.location != old.location {
        return Some(format!("redirects to the internal port: {}", now.location));
    }
    None
}

/// The sites that answer differently than before, once they had time to come up.
fn compare(before: &[(Target, Answer)], new: Ports) -> Result<Vec<String>, String> {
    let end = Instant::now() + HEAL;
    let mut todo: Vec<&(Target, Answer)> = before.iter().collect();
    loop {
        let now = probe_all(&todo.iter().map(|(t, _)| t).collect::<Vec<_>>())?;
        let bad: Vec<(&(Target, Answer), String)> = todo.iter().zip(&now).filter_map(|(row, a)| Some((*row, differs(&row.1, a.as_ref(), new)?))).collect();
        if bad.is_empty() || Instant::now() > end || go_on().is_err() {
            return Ok(bad.iter().map(|((t, _), why)| format!("{}://{}/: {why}", if t.tls { "https" } else { "http" }, t.host)).collect());
        }
        todo = bad.into_iter().map(|(row, _)| row).collect();
        std::thread::sleep(Duration::from_secs(2));
    }
}

// ---------------- apply ----------------

/// Runs the web server's own check and returns its messages. OpenLiteSpeed exits with 1 for harmless warnings too, so
/// there only messages that are not in `known` (the result before the change) count.
fn config_test(log: &Log, plan: &Plan, known: Option<&HashSet<String>>) -> Result<HashSet<String>, String> {
    static VARIES: LazyLock<Regex> = LazyLock::new(|| rx(r"^\d{4}-\d\d-\d\d \S+ |\[\d+\] |:\d+$"));
    let Some(test) = plan.test.as_ref().filter(|_| ws::live(plan.root)) else { return Ok(HashSet::new()) };
    if plan.kind != Kind::OpenLiteSpeed {
        return run(log, test, plan.root).map(|()| HashSet::new());
    }
    let r = attempt(log, test, plan.root)?;
    let got: HashSet<String> = r.text.lines().filter(|l| !l.trim().is_empty()).map(|l| VARIES.replace_all(l, "").into_owned()).collect();
    let mut fresh: Vec<&str> = got.iter().filter(|l| known.map_or_else(|| l.contains("[ERROR]"), |k| !k.contains(*l))).map(String::as_str).collect();
    fresh.sort_unstable();
    if r.code != 0 && !fresh.is_empty() {
        return Err(format!("{} reported:\n{}", shown(test), fresh.join("\n")));
    }
    Ok(got)
}

/// Waits until the ports are held as wanted. `ok` gets port → the process that listens.
fn wait_ports(ok: impl Fn(&HashMap<u16, Option<String>>) -> bool, what: &str) -> Result<(), String> {
    let end = Instant::now() + HEAL;
    while Instant::now() < end {
        go_on()?;
        let mut held: HashMap<u16, Option<String>> = HashMap::new();
        for r in ws::listening("/") {
            let process = held.entry(r.port).or_default();
            *process = process.take().or(r.process);
        }
        if ok(&held) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    Err(what.to_string())
}

fn template(cfg: &Config, name: &str) -> Result<String, String> {
    let p = cfg.base.join("deploy/systemd").join(name);
    std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))
}

/// Notes a unit file in the backup and writes it.
fn unit(b: &mut Backup, name: &str, text: &str) -> Result<(), String> {
    let path = format!("/etc/systemd/system/{name}");
    b.keep(&path)?;
    write(b.root, &path, text)
}

/// cPanel's web server listens on the public address: only this server itself may reach the new ports.
fn guard(cfg: &Config, log: &Log, plan: &Plan, b: &mut Backup) -> Result<(), String> {
    if !plan.kind.cpanel() {
        return Ok(());
    }
    let name = format!("{GUARD}.service");
    let text = template(cfg, &format!("{name}.tpl"))?
        .replace("@RULE@", "-p tcp -m multiport --dports @PORTS@ -m addrtype ! --src-type LOCAL -j DROP")
        .replace("@PORTS@", &format!("{},{}", plan.new.http, plan.new.https));
    unit(b, &name, &text)?;
    run(log, &cmd(&["systemctl", "daemon-reload"]), plan.root)?;
    run(log, &cmd(&["systemctl", "enable", "--now", &name]), plan.root)
}

fn selinux(log: &Log, plan: &Plan, b: &mut Backup) -> Result<(), String> {
    let (todo, live) = (plan.selinux(), ws::live(plan.root));
    if !todo.is_empty() && live && ws::which("/", "semanage").is_none() {
        run(log, &cmd(&["dnf", "-y", "install", "policycoreutils-python-utils"]), plan.root)?;
    }
    for (c, undo) in todo {
        if c[0] == "setsebool" {
            if live && ws::out_of(&["getsebool", "haproxy_connect_any"]).contains("--> on") {
                continue;
            }
            run(log, &c, plan.root)?;
        } else if attempt(log, &c, plan.root)?.code != 0 {
            // the port already belongs to another type
            let change: Cmd = c.iter().map(|w| if w == "-a" { "-m".into() } else { w.clone() }).collect();
            run(log, &change, plan.root)?;
        }
        b.did(undo)?;
    }
    Ok(())
}

fn apply(cfg: &Config, data: &str, root: &str) -> Result<i32, String> {
    let mut log = Log::default();
    let (d, parsed) = ws::detect(root);
    if planned::situation(&d) == Situation::Fronted {
        log.say("HAProxy already stands in front on this server; nothing to do.");
        return Ok(0);
    }
    let why = planned::blockers(cfg, &d, &parsed, root);
    if !why.is_empty() {
        log.say(&format!("This server cannot be switched by script:\n{}\n", list(&why)));
        print(&planned::show(cfg, &d, &parsed, root, data)?);
        return Ok(1);
    }
    let plan = Plan::new(cfg, &d, &parsed, root)?;
    let live = ws::live(root);
    let (mut known, mut before) = (HashSet::new(), Vec::new());
    if live {
        if plan.test.is_some() {
            log.say("Checking the present configuration");
            known = config_test(&log, &plan, None).map_err(|e| format!("the web server configuration is not valid now; repair it first:\n{e}"))?;
        }
        let rows = targets(&d, &parsed);
        let answers = probe_all(&rows.iter().collect::<Vec<_>>())?;
        let all = rows.len();
        before = rows.into_iter().zip(answers).filter_map(|(t, a)| Some((t, a?))).collect();
        log.say(&format!("Sites that answer now: {} of {all} requests", before.len()));
        if before.is_empty() {
            return Err("no site answers now, so the result could not be checked".into());
        }
    }
    let was_active = live && capture(&cmd(&["systemctl", "is-active", "--quiet", "haproxy"]))?.code == 0;
    let mut b = Backup::new(data, root, &plan, was_active)?;
    log.path = Some(format!("{}/log.txt", b.dir));
    log.say(&format!("Backup: {}", b.dir));
    if live {
        hold_signals();
        roll_back_on_panic(&log, &b.dir);
    }
    let done = switch(cfg, &log, &plan, &mut b, &before, &known).and_then(|()| go_on());
    if live {
        drop(std::panic::take_hook());
    }
    if let Err(e) = done {
        log.say(&format!("\nError: {e}\n\nRolling back"));
        run_rollback(&log, &b.dir);
        if live {
            // the signal has been answered; the sites still get their time to come up
            INTERRUPTED.store(false, Ordering::SeqCst);
            let left = compare(&before, plan.new)?;
            log.say(&if left.is_empty() { "All sites answer as before.".into() } else { format!("Still different:\n{}", list(&left)) });
        }
        return Ok(1);
    }
    log.say(&format!("\nHAProxy now stands in front of {}.", d["web"]["name"].as_str().unwrap_or("the web server")));
    log.say(&format!("To go back: {}/rollback.sh", b.dir));
    log.say(&list(&planned::notes(&plan)));
    Ok(0)
}

/// The hook runs before the program ends, also when a panic is set to abort it.
fn roll_back_on_panic(log: &Log, dir: &str) {
    let (log, dir) = (log.clone(), dir.to_string());
    std::panic::set_hook(Box::new(move |info| {
        log.say(&format!("\nError: {info}\n\nRolling back"));
        run_rollback(&log, &dir);
        std::process::exit(1);
    }));
}

/// The order matters: everything HAProxy needs is in place and checked before the web server's files are touched, those
/// are checked before the web server is restarted, and the ports are free before HAProxy starts.
fn switch(cfg: &Config, log: &Log, plan: &Plan, b: &mut Backup, before: &[(Target, Answer)], known: &HashSet<String>) -> Result<(), String> {
    let (root, live, new) = (plan.root, ws::live(plan.root), plan.new);
    let file = cfg.get("haproxy_cfg");
    log.say("Preparing HAProxy");
    snippet::files(cfg, root)?;
    // not checked by themselves: the new haproxy.cfg is checked together with them
    certsync::sync(cfg, root, false, false)?;
    b.keep(file)?;
    write(root, file, &plan.cfg)?;
    if live {
        snippet::check(cfg, root, file).map_err(|e| format!("haproxy -c rejected the new configuration:\n{e}"))?;
    }
    b.keep(UTC)?;
    write(root, UTC, &template(cfg, "haproxy-utc.conf")?)?;
    selinux(log, plan, b)?;
    guard(cfg, log, plan, b)?;

    go_on()?;
    log.say("Changing the web server");
    for c in &plan.commands {
        b.did(c.undo.clone())?;
        run(log, &c.set, root)?;
        // whmapi1 exits with 0 on errors too
        if live && planned::cpanel_setting(root, c.key).as_deref() != Some(&c.value) {
            return Err(format!("cPanel did not accept {}={}", c.key, c.value));
        }
    }
    for (path, text) in &plan.files {
        b.keep(path)?;
        write(root, path, text)?;
        log.say(&format!("   {path}"));
    }
    if !plan.commands.is_empty() {
        run(log, &rebuild(), root)?;
    }
    config_test(log, plan, Some(known))?;

    log.say("Switching over");
    run(log, &cmd(&["systemctl", "daemon-reload"]), root)?;
    if live && b.active {
        run(log, &cmd(&["systemctl", "stop", "haproxy"]), root)?;
    }
    let start = Instant::now();
    run(log, &plan.restart, root)?;
    if live {
        let name = plan.d["web"]["name"].as_str().unwrap_or("the web server");
        wait_ports(|p| !p.contains_key(&80) && !p.contains_key(&443) && p.contains_key(&new.http), &format!("{name} did not move to port {}", new.http))?;
    }
    run(log, &cmd(&["systemctl", "enable", "haproxy"]), root)?;
    run(log, &cmd(&["systemctl", "restart", "haproxy"]), root)?;
    if live {
        let ours = |p: &HashMap<u16, Option<String>>, port: u16| p.get(&port).is_some_and(|n| n.as_deref() == Some("haproxy"));
        wait_ports(|p| ours(p, 80) && (!plan.values.tls || ours(p, 443)), "HAProxy did not open its ports")?;
        log.say(&format!("The sites were unreachable for about {:.1} seconds", start.elapsed().as_secs_f64()));
        let left = compare(before, new)?;
        go_on()?;
        if !left.is_empty() {
            return Err(format!("these sites answer differently through HAProxy:\n{}", list(&left[..left.len().min(20)])));
        }
        log.say("All sites answer as before");
    }
    let base = std::path::absolute(&cfg.base).map_err(|e| format!("{}: {e}", cfg.base.display()))?;
    let settings = Config::file_path(&cfg.base);
    for ext in ["service", "timer"] {
        let name = format!("{TIMER}.{ext}");
        let text = template(cfg, &format!("{name}.tpl"))?.replace("@DIR@", &base.to_string_lossy()).replace("@CONFIG@", &settings.to_string_lossy());
        unit(b, &name, &text)?;
    }
    b.applied()?;
    run(log, &cmd(&["systemctl", "daemon-reload"]), root)?;
    run(log, &cmd(&["systemctl", "enable", "--now", &format!("{TIMER}.timer")]), root)
}

// ---------------- the command ----------------

/// Words and options of a command line: `--name value`, `--name=value`, and flags without a value.
#[derive(Debug, Default)]
pub struct Options {
    pub words: Vec<String>,
    pub values: HashMap<String, String>,
    pub flags: HashSet<String>,
}

/// `Err` is the exit status: help was asked for, or the line is wrong; either has been printed.
pub fn options(usage: &str, args: &[String], values: &[&str], flags: &[&str]) -> Result<Options, i32> {
    let mut out = Options::default();
    let mut it = args.iter();
    let wrong = |why: String| {
        eprintln!("{}\nerror: {why}", usage.lines().next().unwrap_or(""));
        2
    };
    while let Some(a) = it.next() {
        let (name, inline) = a.split_once('=').map_or((a.as_str(), None), |(n, v)| (n, Some(v)));
        if a == "-h" || a == "--help" {
            print(usage);
            return Err(0);
        } else if values.contains(&name) {
            let v = inline.map(str::to_string).or_else(|| it.next().cloned()).ok_or_else(|| wrong(format!("argument {name}: expected one argument")))?;
            out.values.insert(name.to_string(), v);
        } else if flags.contains(&a.as_str()) {
            out.flags.insert(a.clone());
        } else if a.starts_with('-') {
            return Err(wrong(format!("unrecognized arguments: {a}")));
        } else {
            out.words.push(a.clone());
        }
    }
    Ok(out)
}

/// `serverperimeter front …`; returns the exit status.
pub fn command(cfg: &Config, args: &[String]) -> i32 {
    let o = match options(USAGE, args, &["--root", "--data"], &["--without-haproxy"]) {
        Ok(o) => o,
        Err(code) => return code,
    };
    let root = o.values.get("--root").map_or("/", String::as_str);
    let data = o.values.get("--data").map_or(cfg.get("data_dir"), String::as_str);
    let words: Vec<&str> = o.words.iter().map(String::as_str).collect();
    let as_root = |go: &dyn Fn() -> Result<i32, String>| {
        // SAFETY: only asks for the user this process runs as
        if unsafe { libc::geteuid() } != 0 {
            return Err("run as root".to_string());
        }
        std::env::set_var("PATH", PATH);
        go()
    };
    let done = match words[..] {
        ["plan"] => {
            let (d, parsed) = ws::detect(root);
            planned::show(cfg, &d, &parsed, root, data).map(|t| {
                print(&t);
                0
            })
        }
        ["state"] => {
            print(planned::situation(&ws::detect(root).0).word());
            Ok(0)
        }
        ["check"] => check(cfg, root, o.flags.contains("--without-haproxy")),
        ["apply"] => as_root(&|| apply(cfg, data, root)),
        ["rollback"] => as_root(&|| rollback(data, root, None)),
        ["rollback", stamp] => as_root(&|| rollback(data, root, Some(stamp))),
        _ => {
            eprintln!("{USAGE}");
            return 2;
        }
    };
    done.unwrap_or_else(|e| {
        let _ = writeln!(std::io::stderr(), "Error: {e}");
        1
    })
}

fn check(cfg: &Config, root: &str, without_haproxy: bool) -> Result<i32, String> {
    let (mut d, parsed) = ws::detect(root);
    if without_haproxy {
        d["haproxy"] = json!({"installed": true, "lua": null, "version": null, "proxies": []});
    }
    if planned::situation(&d) == Situation::Fronted {
        return Ok(0);
    }
    let why = planned::blockers(cfg, &d, &parsed, root);
    if why.is_empty() {
        return Plan::new(cfg, &d, &parsed, root).map(|_| 0);
    }
    print(&list(&why));
    Ok(1)
}

#[cfg(test)]
#[path = "front_tests.rs"]
pub mod testing;
