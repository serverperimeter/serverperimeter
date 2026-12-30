//! Which addresses are denied now, read from the map files as they are.

use crate::lock::Mutex;
use crate::netset::Net;
use crate::App;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::SystemTime;

/// What was made of map files, by name; made again when the file changed.
pub struct MapFiles<T>(Mutex<HashMap<&'static str, (Option<SystemTime>, Arc<T>)>>);

impl<T> Default for MapFiles<T> {
    fn default() -> Self {
        MapFiles(Mutex::default())
    }
}

impl<T> MapFiles<T> {
    /// `make` gets the text of the file, empty when there is none.
    pub fn read(&self, app: &App, name: &'static str, make: impl FnOnce(&str) -> T) -> Arc<T> {
        let path = app.writer.maps.path(name);
        let changed = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
        let mut files = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, made)) = files.get(name) {
            if *at == changed {
                return made.clone();
            }
        }
        let made = Arc::new(make(&String::from_utf8_lossy(&std::fs::read(&path).unwrap_or_default())));
        files.insert(name, (changed, made.clone()));
        made
    }
}

/// The lines of a map file: key and value.
pub fn lines(text: &str) -> impl Iterator<Item = (&str, &str)> {
    text.lines().map(str::trim).filter(|l| !l.is_empty()).map(|l| l.split_once(' ').unwrap_or((l, "")))
}

/// (IPv4?, prefix length) → network → value, in the order the lengths first appear in the file
type Nets = Vec<((bool, u8), HashMap<u128, String>)>;

fn nets(text: &str) -> Nets {
    let mut groups = Nets::new();
    for (key, value) in lines(text) {
        let Some(n) = Net::parse(key) else { continue };
        let group = (n.first.is_ipv4(), n.len);
        let at = groups.iter().position(|g| g.0 == group).unwrap_or_else(|| {
            groups.push((group, HashMap::new()));
            groups.len() - 1
        });
        // (a network's own address has no bits below its prefix, so it is the key as it stands)
        groups[at].1.insert(n.bits().0, value.trim().to_string());
    }
    groups
}

#[derive(Default)]
pub struct Denied(MapFiles<Nets>);

impl Denied {
    fn value(&self, app: &App, name: &'static str, ip: IpAddr) -> Option<String> {
        let (x, bits) = Net { first: ip, len: 0 }.bits();
        self.0.read(app, name, nets).iter().filter(|((v4, _), _)| *v4 == ip.is_ipv4()).find_map(|((_, len), nets)| {
            let shift = bits - u32::from(*len);
            nets.get(&if *len == 0 { 0 } else { x >> shift << shift }).cloned()
        })
    }

    /// Which deny map holds the address now: (map, value). The allow list comes first.
    pub fn state(&self, app: &App, ip: &str) -> Option<(&'static str, String)> {
        let a: IpAddr = ip.parse().ok()?;
        if self.value(app, "wl", a).is_some() {
            return None;
        }
        if let Some(v) = self.value(app, "ban", a) {
            return Some(("ban", v));
        }
        if app.pro.abuse_listed(ip) {
            return Some(("abuse", "abuse".into()));
        }
        self.value(app, "feed", a).map(|v| ("feed", v))
    }
}
