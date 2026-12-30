//! What comes from the socket. Fed while the tab is closed too: flood, outcomes of the check page, notifications.
use super::win::Win;
use super::{alerts, quick, replay, side, table};
use crate::prelude::*;
use crate::ws::{self, Pack};
use std::collections::{HashSet, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};

const RING: usize = 5000;
thread_local! {
    static STARTED: Cell<bool> = const { Cell::new(false) };
    static LIVE: RefCell<Win> = RefCell::default();
    /// The last events without those the server sent twice, oldest first.
    static BUF: RefCell<VecDeque<Rc<Value>>> = const { RefCell::new(VecDeque::new()) };
    /// While past events come in: those we already had.
    static BACK: RefCell<Option<HashSet<u64>>> = const { RefCell::new(None) };
    /// Packets of the last 5 seconds: (when, came, shown)
    static RATE: RefCell<VecDeque<(f64, usize, usize)>> = const { RefCell::new(VecDeque::new()) };
    static SAMPLED: Cell<f64> = const { Cell::new(0.0) };
}

pub fn start() {
    if STARTED.replace(true) {
        return;
    }
    ws::ring().iter().for_each(|e| event(e, false));
    BACK.with_borrow_mut(|b| *b = None);
    ws::on_event(event);
    ws::on_pack(pack);
    ws::keep_awake(|| super::state::st(|s| s.notify));
}

/// Equal for two copies of one event.
pub fn sig(e: &Value, keys: &[&str]) -> u64 {
    let mut h = DefaultHasher::new();
    for k in keys {
        match e.g(k) {
            Value::String(s) => s.hash(&mut h),
            Value::Number(n) => n.as_f64().unwrap_or(0.0).to_bits().hash(&mut h),
            v => v.text().hash(&mut h),
        }
    }
    h.finish()
}
const SAME: [&str; 10] = ["ts", "ip", "method", "host", "path", "query", "st", "bytes", "ms", "ua"];

fn event(e: &Rc<Value>, live: bool) {
    if !live {
        // After a reconnect the server sends the last events again: those we have are left out. Equal rows within one packet
        // are requests of their own and stay.
        let seen = BACK.with_borrow_mut(|b| b.get_or_insert_with(|| BUF.with_borrow(|l| l.iter().map(|e| sig(e, &SAME)).collect())).contains(&sig(e, &SAME)));
        if seen {
            return;
        }
    }
    let f = LIVE.with_borrow_mut(|w| w.ingest(e));
    BUF.with_borrow_mut(|b| {
        if b.len() >= RING {
            b.pop_front();
        }
        b.push_back(e.clone());
    });
    if live {
        alerts::check(e, &f);
        quick::count(e);
    }
    if replay::on() {
        return;
    }
    if super::state::st(|s| s.visible && !s.paused) {
        side::push(e);
    }
    table::feed(e);
}
fn pack(p: &Pack) {
    BACK.with_borrow_mut(|b| *b = None);
    let Pack::Data { n, sent, back, .. } = p else { return };
    if n > sent {
        LIVE.with_borrow_mut(|w| w.gap(ws::server_now()));
        SAMPLED.set(now_ms());
    }
    RATE.with_borrow_mut(|r| {
        if !back {
            r.push_back((now_ms(), *n, *sent));
        }
        trim(r)
    });
}
fn trim(r: &mut VecDeque<(f64, usize, usize)>) {
    let from = now_ms() - 5000.0;
    while r.front().is_some_and(|x| x.0 < from) {
        r.pop_front();
    }
}
/// Requests of the last 5 seconds: (came, shown).
pub fn rate() -> (usize, usize) {
    RATE.with_borrow_mut(|r| {
        trim(r);
        r.iter().fold((0, 0), |a, x| (a.0 + x.1, a.1 + x.2))
    })
}
/// Was the stream a sample at any time since then (ms)?
pub fn sampled_since(ms: f64) -> bool {
    SAMPLED.get() >= ms
}
/// When the last incomplete packet came (server time).
pub fn hole() -> f64 {
    LIVE.with_borrow(|w| w.hole)
}
/// Time of the last event in memory.
pub fn last_ts() -> Option<f64> {
    BUF.with_borrow(|b| b.back().map(|e| e.g("ts").f()))
}
/// Addresses of the last `n` events and the given ones, each once.
pub fn seen_ips(mut first: Vec<String>, n: usize) -> Vec<String> {
    let mut had: HashSet<String> = HashSet::new();
    first.retain(|x| had.insert(x.clone()));
    BUF.with_borrow(|b| {
        for e in b.iter().rev().take(n) {
            let ip = e.g("ip").s();
            if !had.contains(ip) {
                had.insert(ip.into());
                first.push(ip.into());
            }
        }
    });
    first
}

/// The window that belongs to what is on screen: the live one or that of the replay.
pub fn engine<R>(f: impl FnOnce(&Win) -> R) -> R {
    if replay::on() { replay::window(f) } else { LIVE.with_borrow(f) }
}
pub fn now_t() -> f64 {
    if replay::on() { replay::time() } else { ws::server_now() }
}
/// Events in memory, oldest first (in a replay: those played so far).
pub fn events() -> Vec<Rc<Value>> {
    if replay::on() { replay::played() } else { BUF.with_borrow(|b| b.iter().cloned().collect()) }
}
