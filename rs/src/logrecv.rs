//! Receives HAProxy's request log over UDP and writes the file the panel reads (`log_listen`), for systems whose own
//! syslog is not ours to configure. Where rsyslog writes the file this is off.
//!
//! The file is put aside every day and when it grows large, compressed, and kept for as long as the history reaches.

use std::fs::File;
use std::io::Write;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::time::Duration;

const KEEP: Duration = Duration::from_secs(8 * 86400);
/// One file never gets larger than this, and all put aside together not larger than `TOTAL`.
const LARGEST: u64 = 512 << 20;
const TOTAL: u64 = 2 << 30;

fn day() -> i64 {
    crate::db::now() as i64 / 86400
}

fn day_of(path: &Path) -> Option<i64> {
    let t = std::fs::metadata(path).ok()?.modified().ok()?;
    Some(t.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs() as i64 / 86400)
}

fn open(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    File::options().append(true).create(true).mode(0o600).open(path)
}

/// Compresses a file put aside; the time of its last line stays the time of the file, the reader orders by it.
fn pack(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let gz = PathBuf::from(format!("{}.gz", path.display()));
    let tmp = PathBuf::from(format!("{}.part", path.display()));
    let mut from = File::open(path)?;
    let written = from.metadata()?.modified()?;
    let out = File::options().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    let mut enc = flate2::write::GzEncoder::new(out, flate2::Compression::fast());
    std::io::copy(&mut from, &mut enc)?;
    let out = enc.finish()?;
    out.set_modified(written)?;
    out.sync_all()?;
    std::fs::rename(&tmp, &gz)?;
    std::fs::remove_file(path)
}

/// Removes what is too old, then the oldest while all together are too large.
fn prune(path: &Path, total: u64) {
    let mut sum = 0;
    for p in crate::collector::rotated_files(&path.to_string_lossy()) {
        let Ok(m) = std::fs::metadata(&p) else { continue };
        sum += m.len();
        let old = m.modified().is_ok_and(|t| t.elapsed().is_ok_and(|e| e > KEEP));
        if old || sum > total {
            let _ = std::fs::remove_file(&p);
        }
    }
}

fn put_aside(path: &Path) -> std::io::Result<()> {
    let name = PathBuf::from(format!("{}-{}", path.display(), jiff::Timestamp::now().strftime("%Y%m%d%H%M%S")));
    std::fs::rename(path, &name)?;
    let path = path.to_path_buf();
    // the reader is given time to take the last lines of the file it has open
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(10));
        if let Err(e) = pack(&name) {
            eprintln!("serverperimeter: {}: {e}", name.display());
        }
        prune(&path, TOTAL);
    });
    Ok(())
}

fn receive(socket: &UdpSocket, path: &Path) -> std::io::Result<()> {
    if day_of(path).is_some_and(|d| d != day()) {
        put_aside(path)?;
    }
    let mut file = open(path)?;
    let (mut size, mut today) = (file.metadata()?.len(), day());
    let mut buf = vec![0u8; 65536];
    loop {
        // room for the line end
        let end = buf.len() - 1;
        let mut n = match socket.recv(&mut buf[..end]) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        while n > 0 && matches!(buf[n - 1], b'\n' | 0) {
            n -= 1;
        }
        if n == 0 {
            continue;
        }
        buf[n] = b'\n';
        if day() != today || size >= LARGEST {
            put_aside(path)?;
            file = open(path)?;
            (size, today) = (0, day());
        }
        file.write_all(&buf[..=n])?;
        size += n as u64 + 1;
    }
}

/// `listen`: address and port, empty when something else writes the file.
pub fn start(listen: &str, path: &str) -> std::io::Result<()> {
    if listen.is_empty() {
        return Ok(());
    }
    let socket = UdpSocket::bind(listen)?;
    let size: libc::c_int = 4 << 20;
    // SAFETY: the descriptor is open and `size` is a c_int as SO_RCVBUF wants. A refusal leaves the smaller default.
    unsafe {
        libc::setsockopt(std::os::fd::AsRawFd::as_raw_fd(&socket), libc::SOL_SOCKET, libc::SO_RCVBUF, (&raw const size).cast(), std::mem::size_of_val(&size) as libc::socklen_t);
    }
    let path = PathBuf::from(path);
    std::thread::Builder::new().name("sp-logrecv".into()).spawn(move || loop {
        if let Err(e) = receive(&socket, &path) {
            eprintln!("serverperimeter: request log {}: {e}", path.display());
            std::thread::sleep(Duration::from_secs(5));
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_arrive_and_old_files_are_packed() {
        let dir = std::env::temp_dir().join(format!("sp-logrecv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("requests.log");
        // yesterday's file is put aside before the first line of today
        std::fs::write(&log, "yesterday\n").unwrap();
        File::options().append(true).open(&log).unwrap().set_modified(std::time::SystemTime::now() - Duration::from_secs(86400)).unwrap();
        let port = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        start(&format!("127.0.0.1:{port}"), log.to_str().unwrap()).unwrap();
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        for l in ["one", "two\n", "\n"] {
            s.send_to(l.as_bytes(), ("127.0.0.1", port)).unwrap();
        }
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while std::fs::read_to_string(&log).unwrap_or_default() != "one\ntwo\n" {
            assert!(std::time::Instant::now() < until, "{:?}", std::fs::read_to_string(&log));
            std::thread::sleep(Duration::from_millis(20));
        }
        let aside = crate::collector::rotated_files(log.to_str().unwrap());
        assert_eq!(aside.len(), 1, "{aside:?}");
        let before = std::fs::metadata(&aside[0]).unwrap().modified().unwrap();
        pack(Path::new(&aside[0])).unwrap();
        let packed = crate::collector::rotated_files(log.to_str().unwrap());
        assert_eq!(packed, [format!("{}.gz", aside[0])]);
        assert_eq!(std::fs::metadata(&packed[0]).unwrap().modified().unwrap(), before);
        prune(&log, 0);
        assert!(crate::collector::rotated_files(log.to_str().unwrap()).is_empty(), "too large together: the oldest go");
        let _ = std::fs::remove_dir_all(dir);
    }
}
