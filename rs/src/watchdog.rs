//! Tells systemd that the panel works, as long as it does. A panel that hangs is not a panel that has ended: without
//! this it would stay the way it is until someone notices, with expired bans still in force and nothing recorded.
//!
//! What is asked every few seconds is what a request needs: the async runtime, a thread for blocking work, the panel
//! database and the locks of the rule writer. When one of them does not answer, nothing is reported, and systemd starts
//! the panel again after `WatchdogSec`. Without `WatchdogSec` in the unit this module does nothing.

use crate::App;
use std::os::unix::net::UnixDatagram;
use std::sync::mpsc::{sync_channel, RecvTimeoutError};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn tell(socket: &str, text: &str) -> std::io::Result<()> {
    let s = UnixDatagram::unbound()?;
    #[cfg(target_os = "linux")]
    if let Some(name) = socket.strip_prefix('@') {
        use std::os::linux::net::SocketAddrExt;
        s.send_to_addr(text.as_bytes(), &std::os::unix::net::SocketAddr::from_abstract_name(name)?)?;
        return Ok(());
    }
    s.send_to(text.as_bytes(), socket)?;
    Ok(())
}

/// Everything a request may have to wait for, once.
fn touch(app: &App) {
    drop(app.db.conn());
    app.writer.maps.touch();
    app.pro.touch();
    app.log.touch();
}

/// `socket`: systemd's `NOTIFY_SOCKET`.
pub fn start(app: &Arc<App>, socket: Option<String>) {
    let Some(socket) = socket else { return };
    let Some(limit) = std::env::var("WATCHDOG_USEC").ok().and_then(|v| v.parse().ok()).map(Duration::from_micros) else { return };
    let (app, rt) = (app.clone(), tokio::runtime::Handle::current());
    let every = (limit / 6).max(Duration::from_secs(1));
    let watch = move || loop {
        let (done, answer) = sync_channel::<()>(1);
        let a = app.clone();
        rt.spawn(async move {
            let _ = tokio::task::spawn_blocking(move || touch(&a)).await;
            let _ = done.send(());
        });
        let asked = Instant::now();
        let mut said = false;
        // one question at a time: a hanging panel must not collect hanging threads
        loop {
            match answer.recv_timeout(every) {
                Ok(()) => break,
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) if !said => {
                    said = true;
                    eprintln!("serverperimeter: no answer from inside for {} s; systemd starts the panel again after {} s", asked.elapsed().as_secs(), limit.as_secs());
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
        if let Err(e) = tell(&socket, "WATCHDOG=1") {
            eprintln!("serverperimeter: watchdog: {e}");
        }
        std::thread::sleep(every);
    };
    if let Err(e) = std::thread::Builder::new().name("gw-watchdog".into()).spawn(watch) {
        eprintln!("serverperimeter: watchdog: {e}");
    }
}
