//! Live events: /ws?ip=<ip> sends only what this address does. Also the automatic refresh.
use super::html::*;
use super::{ip, load, page, st, up};
use crate::prelude::*;
use crate::ws;
use web_sys::WebSocket;

const KEEP: usize = 2000;
thread_local! {
    static SOCK: RefCell<Option<WebSocket>> = const { RefCell::new(None) };
    /// Counts connections: what an old one still sends is ignored.
    static TURN: Cell<u64> = const { Cell::new(0) };
    static AGAIN: Timer = Timer::default();
    static AUTO: Interval = Interval::default();
    static PAINT: RafOnce = RafOnce::new(page::paint_events);
}

pub fn auto_on() -> bool {
    AUTO.with(Interval::running)
}
pub fn set_auto(on: bool) {
    AUTO.with(|a| if on { a.set(15_000, || spawn(load::load())) } else { a.clear() })
}

/// "waiting", "5 new", … beside the switch.
pub fn status() {
    let Some(e) = find("#ipp-livest") else { return };
    let (on, n) = up(|p| (p.live_on, p.live_n));
    let open = SOCK.with_borrow(|s| s.as_ref().is_some_and(|s| s.ready_state() == WebSocket::OPEN));
    e.txt(&match (on, open) {
        (false, _) => String::new(),
        (_, false) => t("ip.ev.connecting"),
        _ if n > 0.0 => tx!("ip.ev.new_n", n = n),
        _ => t("ip.ev.wait"),
    })
}
pub fn set_live(on: bool) {
    up(|p| (p.live_on, p.live_n) = (on, 0.0));
    connect()
}

pub fn connect() {
    AGAIN.with(Timer::clear);
    let turn = TURN.get() + 1;
    TURN.set(turn);
    if let Some(s) = SOCK.take() {
        s.set_onclose(None);
        let _ = s.close();
    }
    if st().live_on {
        let s = ws::open(
            &format!("/ws?ip={}", encode(&ip())),
            status,
            move |d| {
                if TURN.get() == turn {
                    packet(d)
                }
            },
            move || {
                if TURN.get() == turn && st().live_on {
                    AGAIN.with(|a| a.set(3000, connect))
                }
                status()
            },
        );
        SOCK.with_borrow_mut(|k| *k = s);
    }
    status()
}
fn packet(d: &str) {
    let Ok(mut d) = serde_json::from_str::<Value>(d) else { return };
    let Some(Value::Array(l)) = d.get_mut("ev").map(Value::take) else { return };
    let added = up(|p| {
        if p.p.is_none() || p.range.archive() || !p.live_on {
            return false;
        }
        let new: Vec<Rc<Value>> = l.into_iter().filter(|e| e.g("ip").s() == &*p.ip).map(Rc::new).collect();
        if new.is_empty() {
            return false;
        }
        p.live_n += Some(d.g("n").f()).filter(|n| *n > 0.0).unwrap_or(new.len() as f64);
        let evs = Rc::make_mut(&mut p.events);
        evs.extend(new);
        evs.drain(..evs.len().saturating_sub(KEEP));
        true
    });
    if added {
        status();
        PAINT.with(RafOnce::call)
    }
}
