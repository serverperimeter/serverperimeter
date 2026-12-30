//! The one WebSocket. The server sends at most four packets a second: {ev: [event…], n, back, sec, now, gap}
//!   ev    events; with `back` they are past ones (the last 5000 at the start, or what a pause left out)
//!   n     how many requests there really were; more than `ev` holds means that the list is a sample
//!   sec   counter rows of the seconds that changed (live/seconds); always complete
//! The stream stops while the tab is in the background unless `keep_awake` says otherwise.
use crate::core::to_login;
use crate::dom::*;
use crate::i18n::t;
use crate::json::{Jx, Value};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use wasm_bindgen::{closure::Closure, JsCast};
use web_sys::WebSocket;

const RING_MAX: usize = 5000;

#[derive(Clone)]
pub enum Pack {
    /// Connection was lost or paused: counters have to be read again.
    Gap,
    Data { n: usize, sent: usize, back: bool, sec: Rc<Vec<Value>> },
}
type EvFn = Rc<dyn Fn(&Rc<Value>, bool)>;
type PackFn = Rc<dyn Fn(&Pack)>;

#[derive(Default)]
struct W {
    subs: Vec<(u64, EvFn)>,
    packs: Vec<(u64, PackFn)>,
    awake: Vec<Rc<dyn Fn() -> bool>>,
    ring: VecDeque<Rc<Value>>,
    sock: Option<WebSocket>,
    lamp: Option<HtmlElement>,
}
thread_local! {
    static W_: RefCell<W> = RefCell::default();
    static ID: Cell<u64> = const { Cell::new(1) };
    static RETRY: Cell<i32> = const { Cell::new(1000) };
    static SKEW: Cell<f64> = const { Cell::new(0.0) };
    static HELD: Cell<bool> = const { Cell::new(false) };
    static AGAIN: Timer = Timer::default();
    static HOLD: Timer = Timer::default();
}
/// Ends a subscription with `off()`.
pub struct Off(u64);
impl Off {
    pub fn off(&self) {
        W_.with_borrow_mut(|w| {
            w.subs.retain(|x| x.0 != self.0);
            w.packs.retain(|x| x.0 != self.0);
        })
    }
}
/// `f(event, live)`; `live` is false for past events.
pub fn on_event(f: impl Fn(&Rc<Value>, bool) + 'static) -> Off {
    let id = ID.replace(ID.get() + 1);
    W_.with_borrow_mut(|w| w.subs.push((id, Rc::new(f))));
    Off(id)
}
pub fn on_pack(f: impl Fn(&Pack) + 'static) -> Off {
    let id = ID.replace(ID.get() + 1);
    W_.with_borrow_mut(|w| w.packs.push((id, Rc::new(f))));
    Off(id)
}
/// While `f` answers true the stream goes on in a background tab (browser notifications are on).
pub fn keep_awake(f: impl Fn() -> bool + 'static) {
    W_.with_borrow_mut(|w| w.awake.push(Rc::new(f)))
}
/// The last events, oldest first.
pub fn ring() -> Vec<Rc<Value>> {
    W_.with_borrow(|w| w.ring.iter().cloned().collect())
}
pub fn server_now() -> f64 {
    now_ms() / 1000.0 - SKEW.get()
}
pub fn connected() -> bool {
    W_.with_borrow(|w| w.sock.as_ref().is_some_and(|s| s.ready_state() == WebSocket::OPEN))
}

pub fn start(lamp: HtmlElement) {
    W_.with_borrow_mut(|w| w.lamp = Some(lamp));
    connect();
    listen(&document(), "visibilitychange", |_| {
        HOLD.with(Timer::clear);
        if document().hidden() {
            hold_in(5000);
            return;
        }
        let state = W_.with_borrow(|w| w.sock.as_ref().map(|s| s.ready_state()));
        if state.is_none_or(|s| s > WebSocket::OPEN) {
            connect()
        } else if HELD.replace(false) {
            send("resume")
        }
    });
}
fn hold_in(ms: i32) {
    HOLD.with(|h| h.set(ms, hold))
}
fn hold() {
    if !document().hidden() || HELD.get() || !connected() {
        return;
    }
    let awake = W_.with_borrow(|w| w.awake.clone());
    if awake.iter().any(|f| f()) {
        return hold_in(30_000);
    }
    HELD.set(true);
    send("pause")
}
fn send(s: &str) {
    if let Some(k) = W_.with_borrow(|w| w.sock.clone()) {
        let _ = k.send_with_str(s);
    }
}
fn lamp(on: bool) {
    if let Some(l) = W_.with_borrow(|w| w.lamp.clone()) {
        l.cls("on", on);
        l.set("title", &t(if on { "core.ws.on" } else { "core.ws.off" }));
    }
}
fn tell(p: &Pack) {
    let l: Vec<PackFn> = W_.with_borrow(|w| w.packs.iter().map(|x| x.1.clone()).collect());
    l.iter().for_each(|f| f(p))
}

/// Address of a socket on this host.
pub fn url(path: &str) -> String {
    let l = window().location();
    let s = if l.protocol().is_ok_and(|p| p == "https:") { "wss" } else { "ws" };
    format!("{s}://{}{path}", l.host().unwrap_or_default())
}
/// Opens a socket; every text message goes to `msg`, the end to `closed`. The IP page uses it too.
pub fn open(path: &str, opened: impl FnMut() + 'static, mut msg: impl FnMut(&str) + 'static, closed: impl FnMut() + 'static) -> Option<WebSocket> {
    let s = WebSocket::new(&url(path)).ok()?;
    let f = Closure::<dyn FnMut()>::new(opened).into_js_value();
    s.set_onopen(Some(f.unchecked_ref()));
    let f = Closure::<dyn FnMut(web_sys::MessageEvent)>::new(move |e: web_sys::MessageEvent| {
        if let Some(d) = e.data().as_string() {
            msg(&d)
        }
    })
    .into_js_value();
    s.set_onmessage(Some(f.unchecked_ref()));
    let f = Closure::<dyn FnMut()>::new(closed).into_js_value();
    s.set_onclose(Some(f.unchecked_ref()));
    Some(s)
}

fn connect() {
    AGAIN.with(Timer::clear);
    let s = open(
        "/ws",
        || {
            RETRY.set(1000);
            HELD.set(false);
            lamp(true);
            tell(&Pack::Gap);
            if document().hidden() {
                hold_in(5000)
            }
        },
        |d| {
            if let Ok(v) = serde_json::from_str::<Value>(d) {
                packet(v)
            }
        },
        || {
            if !connected() {
                lamp(false);
                schedule()
            }
        },
    );
    if s.is_none() {
        schedule()
    }
    W_.with_borrow_mut(|w| w.sock = s);
}
fn packet(mut d: Value) {
    let Some(Value::Array(list)) = d.get_mut("ev").map(Value::take) else { return };
    let live = !d.g("back").on();
    let sent = list.len();
    let subs: Vec<EvFn> = W_.with_borrow(|w| w.subs.iter().map(|x| x.1.clone()).collect());
    for e in list {
        if !e.g("ip").on() {
            continue;
        }
        let e = Rc::new(e);
        W_.with_borrow_mut(|w| {
            if w.ring.len() >= RING_MAX {
                w.ring.pop_front();
            }
            w.ring.push_back(e.clone());
        });
        subs.iter().for_each(|f| f(&e, live));
    }
    if live && d.g("now").on() {
        SKEW.set(now_ms() / 1000.0 - d.g("now").f());
    }
    if d.g("gap").on() {
        tell(&Pack::Gap)
    }
    let sec = match d.get_mut("sec").map(Value::take) {
        Some(Value::Array(a)) => a,
        _ => vec![],
    };
    let n = Some(d.g("n").f() as usize).filter(|n| *n > 0).unwrap_or(sent);
    tell(&Pack::Data { n, sent, back: !live, sec: Rc::new(sec) })
}
fn schedule() {
    let wait = RETRY.get();
    RETRY.set((wait * 2).min(30_000));
    AGAIN.with(|a| {
        a.set(wait, || {
            spawn(async {
                // a session that ended also refuses the socket: a cheap request tells the two apart
                if let Ok(r) = wasm_bindgen_futures::JsFuture::from(window().fetch_with_str("/api/me")).await {
                    if r.unchecked_into::<web_sys::Response>().status() == 401 {
                        return to_login();
                    }
                }
                if !document().hidden() {
                    connect()
                }
            })
        })
    })
}
