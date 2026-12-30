//! Copies the TLS certificates of the sites to HAProxy and reloads it when something changed (`serverperimeter certsync`,
//! run by a timer every 15 minutes).
//!
//! Where they come from: cPanel (/var/cpanel/ssl/apache_tls), otherwise the certificate and key pairs declared in the
//! web server's virtual hosts, plus Let's Encrypt certificates no virtual host uses. The result goes to
//! `haproxy_certs`: one PEM file per certificate, 00-default.pem for names without a certificate, and crt-list.txt,
//! which tells HAProxy which certificate belongs to which host name.
//!
//! A new directory is built next to the old one and swapped in only when it is complete, so a full disk or an
//! unreadable source can never empty the old one. If `haproxy -c` rejects the result, the old directory is put back.

use crate::config::Config;
use crate::front::{hold_signals, options, print, PATH};
use crate::webstack::{self as ws, rx};
use regex::Regex;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::process::Command;
use std::sync::LazyLock;
use x509_parser::prelude::{FromDer, SubjectPublicKeyInfo};

const USAGE: &str = "\
usage: serverperimeter certsync [-h] [--no-reload] [--dry-run] [--root ROOT]

Copies the TLS certificates of the sites to HAProxy and reloads it when something changed. Run by a timer every 15 minutes.

Where the certificates come from: cPanel (/var/cpanel/ssl/apache_tls), otherwise the certificate and key pairs declared in
the web server's virtual hosts, plus Let's Encrypt certificates no virtual host uses. The result goes to `haproxy_certs`
(/etc/haproxy/certs): one PEM file per certificate, 00-default.pem for names without a certificate, and crt-list.txt, which
tells HAProxy which certificate belongs to which host name.";

const LIST: &str = "crt-list.txt";
const DEFAULT: &str = "00-default.pem";
const HEAD: &str = "# Written by ServerPerimeter (serverperimeter certsync); changes are overwritten.\n";
const CPANEL_DEFAULT: &str = "/var/cpanel/ssl/cpanel/mycpanel.pem";

/// file name → content
type Dir = BTreeMap<String, Vec<u8>>;

fn note(msg: &str) {
    let _ = writeln!(std::io::stderr(), "certsync: {msg}");
}

/// The PEM holds a certificate and its own, unencrypted key that a TLS library accepts.
fn usable(pem: &[u8]) -> bool {
    let own_key = || -> Option<bool> {
        let certs: Vec<CertificateDer> = CertificateDer::pem_slice_iter(pem).collect::<Result<_, _>>().ok()?;
        let parsed = certs.iter().map(|c| x509_parser::parse_x509_certificate(c).map(|p| p.1)).collect::<Result<Vec<_>, _>>().ok()?;
        let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&PrivateKeyDer::from_pem_slice(pem).ok()?).ok()?;
        let public = key.public_key()?;
        let (_, public) = SubjectPublicKeyInfo::from_der(public.as_ref()).ok()?;
        Some(parsed.first()?.public_key().subject_public_key.data == public.subject_public_key.data)
    };
    own_key().unwrap_or(false)
}

/// Certificate, chain and key files joined; `None` if one cannot be read.
fn pem_of(root: &str, paths: &[&str]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for (i, p) in paths.iter().enumerate() {
        if !paths[..i].contains(p) {
            out.extend(std::fs::read(ws::at(root, &ws::real(root, p))).ok()?.trim_ascii());
            out.push(b'\n');
        }
    }
    Some(out)
}

/// A host name as a file name.
fn label(name: &str) -> String {
    static OTHER: LazyLock<Regex> = LazyLock::new(|| rx(r"[^A-Za-z0-9._-]"));
    let name = name.replace('*', "_wildcard_");
    let name = OTHER.replace_all(&name, "_");
    let name = name.trim_start_matches('.');
    if name.is_empty() { "site".into() } else { name.into() }
}

struct Source {
    label: String,
    /// none: HAProxy uses the names in the certificate
    names: Vec<String>,
    /// none: a file is missing or cannot be read
    pem: Option<Vec<u8>>,
}

/// What the web server answers for an unknown name, and the certificates of the sites.
fn sources(root: &str) -> (Option<Vec<u8>>, Vec<Source>) {
    static NAME: LazyLock<Regex> = LazyLock::new(|| rx(r"^(\*\.)?[a-z0-9._-]+$"));
    if ws::exists(root, ws::CPANEL_TLS) {
        let dir = std::fs::read_dir(ws::at(root, ws::CPANEL_TLS)).into_iter().flatten().flatten();
        let names: BTreeSet<String> = dir.filter(|e| e.path().join("combined").is_file()).filter_map(|e| e.file_name().into_string().ok()).collect();
        let rows = names.iter().map(|n| Source { label: label(n), names: Vec::new(), pem: pem_of(root, &[&format!("{}/{n}/combined", ws::CPANEL_TLS)]) }).collect();
        return (pem_of(root, &[CPANEL_DEFAULT]), rows);
    }
    let vhosts = ws::active_web(root).map(|w| ws::vhosts_of(&w, root).vhosts).unwrap_or_default();
    let (mut rows, mut taken, mut used) = (Vec::new(), HashSet::new(), HashSet::new());
    // (PEM, it belongs to the declared default site)
    let mut default: Option<(Option<Vec<u8>>, bool)> = None;
    for v in &vhosts {
        let (Some(cert), Some(key)) = (&v.cert, &v.key) else { continue };
        used.insert(ws::real(root, cert));
        let names: Vec<String> = v.names.iter().filter(|n| NAME.is_match(n) && taken.insert(n.to_string())).cloned().collect();
        let files: Vec<&str> = [Some(cert), v.chain.as_ref(), Some(key)].into_iter().flatten().map(String::as_str).collect();
        let pem = pem_of(root, &files);
        if default.as_ref().is_none_or(|d| v.default && !d.1) {
            default = Some((pem.clone(), v.default));
        }
        if let Some(first) = names.first() {
            rows.push(Source { label: label(first), names, pem });
        }
    }
    for n in ws::letsencrypt(root).0 {
        let (cert, key) = (format!("/etc/letsencrypt/live/{n}/fullchain.pem"), format!("/etc/letsencrypt/live/{n}/privkey.pem"));
        if !used.contains(&ws::real(root, &cert)) {
            rows.push(Source { label: label(&format!("le-{n}")), names: Vec::new(), pem: pem_of(root, &[&cert, &key]) });
        }
    }
    (default.and_then(|d| d.0), rows)
}

/// The directory as it is.
fn current(path: &str) -> Result<Dir, String> {
    let mut out = Dir::new();
    if !Path::new(path).is_dir() {
        return Ok(out);
    }
    let fail = |e: std::io::Error| format!("{path}: {e}");
    for e in std::fs::read_dir(path).map_err(fail)? {
        let p = e.map_err(fail)?.path();
        if let (true, Some(n)) = (p.is_file(), p.file_name()) {
            let name = n.to_str().ok_or_else(|| format!("{}: a file name that is not text", p.display()))?;
            out.insert(name.to_string(), std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?);
        }
    }
    Ok(out)
}

/// The files named in the old crt-list.
fn listed(cur: &Dir) -> HashSet<String> {
    let text = String::from_utf8_lossy(cur.get(LIST).map_or(&[], Vec::as_slice)).into_owned();
    text.lines().filter_map(|l| l.split_whitespace().next()).filter(|w| !w.starts_with('#')).map(|w| ws::basename(w).to_string()).collect()
}

/// The directory as it should be.
fn wanted(cfg: &Config, root: &str, dest: &str, cur: &Dir) -> Result<Dir, String> {
    let (default, rows) = sources(root);
    let old = listed(cur);
    if !old.is_empty() && rows.is_empty() {
        return Err("no certificate source was found any more; the existing files were kept".into());
    }
    let mut out = Dir::new();
    let mut lines: Vec<(String, Vec<String>)> = Vec::new();
    // content → its line in the list
    let mut by_pem: HashMap<Vec<u8>, usize> = HashMap::new();
    for Source { label, names, pem } in rows {
        let mut file = format!("{label}.pem");
        let pem = match pem.filter(|p| usable(p)) {
            Some(p) => p,
            None => match cur.get(&file).filter(|_| old.contains(&file)) {
                Some(p) => {
                    note(&format!("{label}: the new certificate is not usable; the old one stays"));
                    p.clone()
                }
                None => {
                    note(&format!("{label}: certificate or key is missing, does not match or is encrypted; skipped"));
                    continue;
                }
            },
        };
        // one certificate, several virtual hosts
        if let Some(line) = by_pem.get(&pem).map(|i| &mut lines[*i].1).filter(|l| !l.is_empty() && !names.is_empty()) {
            line.extend(names);
            continue;
        }
        let mut k = 2;
        while out.contains_key(&file) || file == DEFAULT {
            file = format!("{label}-{k}.pem");
            k += 1;
        }
        by_pem.insert(pem.clone(), lines.len());
        out.insert(file.clone(), pem);
        lines.push((file, names));
    }
    let default = match default.filter(|p| usable(p)).or_else(|| cur.get(DEFAULT).filter(|p| usable(p)).cloned()) {
        Some(p) => p,
        None => crate::cert::self_signed(cfg.get("server_ip"))?.into_bytes(),
    };
    out.insert(DEFAULT.into(), default);
    let mut text = HEAD.to_string();
    for (file, names) in &lines {
        text.push_str(&format!("{dest}/{file}"));
        names.iter().for_each(|n| text.extend([" ", n.as_str()]));
        text.push('\n');
    }
    out.insert(LIST.into(), text.into_bytes());
    // files somebody else put here stay
    for (file, data) in cur {
        if !old.contains(file) && !out.contains_key(file) {
            out.insert(file.clone(), data.clone());
        }
    }
    Ok(out)
}

/// `haproxy -c` on the configuration that uses the certificates, when there is one.
fn check(cfg: &Config, root: &str) -> Result<(), String> {
    let (file, dir) = (cfg.get("haproxy_cfg"), cfg.get("haproxy_cfg_dir"));
    let Some(exe) = ws::which("/", "haproxy").filter(|_| ws::live(root) && Path::new(file).exists()) else { return Ok(()) };
    let mut c = Command::new(exe);
    c.args(["-c", "-f", file]);
    if Path::new(dir).is_dir() {
        c.args(["-f", dir]);
    }
    let r = c.output().map_err(|e| format!("haproxy: {e}"))?;
    if r.status.success() {
        return Ok(());
    }
    Err(format!("{}{}", String::from_utf8_lossy(&r.stdout), String::from_utf8_lossy(&r.stderr)).trim().to_string())
}

/// `true` if the directory changed. `verify`: ask `haproxy -c` before keeping the result.
pub fn sync(cfg: &Config, root: &str, dry: bool, verify: bool) -> Result<bool, String> {
    sync_with(cfg, root, dry, || if verify { check(cfg, root) } else { Ok(()) })
}

fn sync_with(cfg: &Config, root: &str, dry: bool, check: impl FnOnce() -> Result<(), String>) -> Result<bool, String> {
    let dest = cfg.get("haproxy_certs").trim_end_matches('/');
    let path = ws::at(root, dest);
    let cur = current(&path)?;
    if !cur.is_empty() && !cur.contains_key(LIST) {
        return Err(format!("{dest} already has files that were not written by this tool; set another directory (serverperimeter config set haproxy_certs=...)"));
    }
    let want = wanted(cfg, root, dest, &cur)?;
    if want == cur {
        return Ok(false);
    }
    if dry {
        let names: BTreeSet<&String> = want.keys().chain(cur.keys()).filter(|n| want.get(*n) != cur.get(*n)).collect();
        print(&format!("would change: {}", names.into_iter().map(String::as_str).collect::<Vec<_>>().join(", ")));
        return Ok(true);
    }
    // in the same directory, so that the swap is a rename
    let new = format!("{}/.certs-{}-{}", ws::dirname(&path), std::process::id(), jiff::Timestamp::now().as_nanosecond());
    let old = format!("{new}.old");
    let done = swap(&path, &new, &old, &want, check);
    if Path::new(&old).is_dir() && !Path::new(&path).is_dir() {
        std::fs::rename(&old, &path).map_err(|e| format!("{path} is missing, its content is in {old}: {e}"))?;
    }
    for p in [&new, &old] {
        let _ = std::fs::remove_dir_all(p);
    }
    done.map(|()| true)
}

fn swap(path: &str, new: &str, old: &str, want: &Dir, check: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
    let place = || -> std::io::Result<()> {
        std::fs::create_dir_all(ws::dirname(path))?;
        std::fs::DirBuilder::new().mode(0o700).create(new)?;
        for (name, data) in want {
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(format!("{new}/{name}"))?;
            f.write_all(data)?;
            f.sync_all()?;
        }
        if Path::new(path).is_dir() {
            std::fs::rename(path, old)?;
        }
        std::fs::rename(new, path)
    };
    place().map_err(|e| format!("{path}: {e}"))?;
    let Err(why) = check() else { return Ok(()) };
    let back = || -> std::io::Result<()> {
        std::fs::rename(path, new)?;
        if Path::new(old).is_dir() {
            std::fs::rename(old, path)?;
        }
        Ok(())
    };
    back().map_err(|e| format!("{path}: haproxy -c rejected the new certificates and the old ones could not be put back: {e}\n{why}"))?;
    Err(format!("haproxy -c rejected the new certificates, the old ones are back:\n{why}"))
}

fn systemctl(args: &[&str]) -> bool {
    Command::new("systemctl").args(args).status().is_ok_and(|s| s.success())
}

/// `serverperimeter certsync …`; returns the exit status.
pub fn command(cfg: &Config, args: &[String]) -> i32 {
    let o = match options(USAGE, args, &["--root"], &["--no-reload", "--dry-run"]) {
        Ok(o) if o.words.is_empty() => o,
        Ok(_) => {
            eprintln!("{USAGE}");
            return 2;
        }
        Err(code) => return code,
    };
    let root = o.values.get("--root").map_or("/", String::as_str);
    let dry = o.flags.contains("--dry-run");
    std::env::set_var("PATH", PATH);
    // ended between the two renames, HAProxy would be left without certificates
    hold_signals();
    let changed = match sync(cfg, root, dry, true) {
        Ok(c) => c,
        Err(e) => {
            note(&e);
            return 1;
        }
    };
    if dry || o.flags.contains("--no-reload") || !ws::live(root) {
        return 0;
    }
    // beside the directory: a reload that failed is tried again, although the files are the same by then
    let pending = format!("{}.reload", cfg.get("haproxy_certs").trim_end_matches('/'));
    if !changed && !Path::new(&pending).exists() {
        return 0;
    }
    let active = systemctl(&["is-active", "--quiet", "haproxy"]);
    if active && !systemctl(&["reload", "haproxy"]) {
        note("systemctl reload haproxy failed");
        if let Err(e) = std::fs::write(&pending, "") {
            note(&format!("{pending}: {e}"));
        }
        return 1;
    }
    if Path::new(&pending).exists() {
        let _ = std::fs::remove_file(&pending);
    }
    if active {
        print("certificates updated, HAProxy reloaded");
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::front::testing::{config, tree};

    fn put(root: &str, path: &str, data: &str) {
        let p = ws::at(root, path);
        std::fs::create_dir_all(ws::dirname(&p)).unwrap();
        std::fs::write(p, data).unwrap();
    }

    fn pair() -> (String, String) {
        let pem = crate::cert::self_signed("127.0.0.1").unwrap();
        let cut = pem.find("-----BEGIN CERTIFICATE").unwrap();
        (pem[cut..].to_string(), pem[..cut].to_string())
    }

    #[test]
    fn a_key_has_to_fit_its_certificate() {
        let ((c1, k1), (_, k2)) = (pair(), pair());
        assert!(usable(format!("{c1}{k1}").as_bytes()));
        assert!(usable(format!("{k1}{c1}").as_bytes()));
        assert!(!usable(format!("{c1}{k2}").as_bytes()));
        assert!(!usable(c1.as_bytes()) && !usable(k1.as_bytes()) && !usable(b"nothing"));
        assert!(!usable(format!("{c1}{}", k1.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY")).as_bytes()));
    }

    #[test]
    fn the_old_directory_survives_every_failure() {
        let (cfg, t) = (config(), tree("nginx", "nginx"));
        let root = t.root.as_str();
        for v in ws::vhosts_of(&ws::active_web(root).unwrap(), root).vhosts {
            if let (Some(c), Some(k)) = (&v.cert, &v.key) {
                let (cert, key) = pair();
                put(root, c, &cert);
                put(root, k, &key);
            }
        }
        let dir = ws::at(root, "/etc/haproxy/certs");
        put(root, "/etc/haproxy/certs/mine.pem", "x");
        assert!(sync(&cfg, root, false, true).unwrap_err().contains("not written by this tool"));
        std::fs::remove_dir_all(&dir).unwrap();

        assert_eq!(sync(&cfg, root, true, true), Ok(true));
        assert!(!Path::new(&dir).exists(), "a dry run writes nothing");
        assert_eq!(sync(&cfg, root, false, true), Ok(true));
        assert_eq!(sync(&cfg, root, false, true), Ok(false));
        let first = current(&dir).unwrap();
        assert_eq!(first.keys().collect::<Vec<_>>(), [DEFAULT, "app.example.pem", LIST, "shop.example.pem"]);
        assert_eq!(first[DEFAULT], first["app.example.pem"], "the default_server of nginx");
        let list = String::from_utf8(first[LIST].clone()).unwrap();
        assert!(list.contains("/etc/haproxy/certs/shop.example.pem shop.example www.shop.example\n"), "{list}");

        // a renewal whose key does not fit
        put(root, "/etc/nginx/tls/shop.crt", &pair().0);
        assert_eq!(sync(&cfg, root, false, true), Ok(false));
        assert_eq!(current(&dir).unwrap(), first);
        // HAProxy does not accept the result
        put(root, "/etc/nginx/sites-available/app", "server { listen 80; server_name z.example; }");
        assert!(sync_with(&cfg, root, false, || Err("unable to load".into())).unwrap_err().contains("the old ones are back"));
        assert_eq!(current(&dir).unwrap(), first);
        // the web server is gone
        std::fs::rename(ws::at(root, "/etc/nginx/nginx.conf"), ws::at(root, "/etc/nginx/off")).unwrap();
        assert!(sync(&cfg, root, false, true).unwrap_err().contains("were kept"));
        assert_eq!(current(&dir).unwrap(), first);
        let left = std::fs::read_dir(ws::at(root, "/etc/haproxy")).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().starts_with(".certs")).count();
        assert_eq!(left, 0);
    }
}
