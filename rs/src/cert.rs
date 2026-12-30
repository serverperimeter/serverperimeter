//! The panel's own certificate. `cert: auto` means a self-signed one in the data directory, made at start when it is
//! missing or ends within 30 days; `cert: off` means plain HTTP, for tests only.

use crate::config::Config;
use rcgen::{CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

const DAYS: i64 = 825;
const RENEW_BEFORE: i64 = 30 * 86400;

pub fn off(cfg: &Config) -> bool {
    matches!(cfg.get("cert").to_lowercase().as_str(), "" | "off" | "none")
}

/// When the first certificate in the file ends (seconds since 1970); `None` when there is none to be read.
fn ends(path: &Path) -> Option<i64> {
    let pem = std::fs::read(path).ok()?;
    let cert = x509_parser::pem::Pem::iter_from_buffer(&pem).flatten().find(|p| p.label == "CERTIFICATE")?;
    Some(cert.parse_x509().ok()?.validity().not_after.timestamp())
}

/// Key and certificate for the names of this server, one after the other in PEM.
pub(crate) fn self_signed(server_ip: &str) -> Result<String, String> {
    let host: String = crate::setup::host_name().chars().take(64).collect();
    let mut names = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    if host != "localhost" && !host.is_empty() && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
        names.push(host.clone());
    }
    if server_ip != "127.0.0.1" {
        names.push(server_ip.to_string());
    }
    let mut p = CertificateParams::new(names).map_err(|e| e.to_string())?;
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, host);
    p.is_ca = IsCa::ExplicitNoCa;
    let today = jiff::Zoned::now().with_time_zone(jiff::tz::TimeZone::UTC).date();
    let day = |n: i64| today.checked_add(jiff::Span::new().days(n)).map(|d| rcgen::date_time_ymd(d.year().into(), d.month() as u8, d.day() as u8)).map_err(|e| e.to_string());
    p.not_before = day(-1)?;
    p.not_after = day(DAYS)?;
    let key = KeyPair::generate().map_err(|e| e.to_string())?;
    let cert = p.self_signed(&key).map_err(|e| e.to_string())?;
    Ok(key.serialize_pem() + &cert.pem())
}

pub fn ensure(cfg: &Config) -> Result<(), String> {
    if !cfg.get("cert").eq_ignore_ascii_case("auto") {
        return Ok(());
    }
    let path = cfg.cert_path();
    if ends(&path).is_some_and(|t| t - crate::db::now() as i64 > RENEW_BEFORE) {
        return Ok(());
    }
    let pem = self_signed(cfg.get("server_ip"))?;
    let tmp = path.with_extension("pem.tmp");
    let write = || -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        }
        std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?.write_all(pem.as_bytes())?;
        std::fs::rename(&tmp, &path)
    };
    write().map_err(|e| format!("{}: {e}", path.display()))?;
    eprintln!("serverperimeter: self-signed certificate made: {}", path.display());
    Ok(())
}
