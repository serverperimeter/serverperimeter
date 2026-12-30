//! Sound (WebAudio), browser notifications, and when either is due.
use super::look::act_name;
use super::query::is_blocked;
use super::signs::{signs, sus_label};
use super::state::{dom, st};
use super::win::{Flags, FLOOD_N};
use super::{replay, tn};
use crate::prelude::*;
use web_sys::{AudioContext, AudioContextState, Notification, NotificationPermission, OscillatorType};

#[derive(Clone, Copy, Default)]
struct Note {
    at: f64,
    /// Held back since then.
    skipped: usize,
}
thread_local! {
    static CTX: RefCell<Option<AudioContext>> = const { RefCell::new(None) };
    static BEEP_AT: Cell<f64> = const { Cell::new(0.0) };
    static OFF: Timer = Timer::default();
    /// 5xx, flood, suspicious
    static NOTES: Cell<[Note; 3]> = const { Cell::new([Note { at: 0.0, skipped: 0 }; 3]) };
}

/// Sound is allowed only from a click or a key of the reader.
pub fn audio_on() -> bool {
    let c = CTX.with_borrow_mut(|c| {
        if c.is_none() {
            *c = AudioContext::new().ok()
        }
        c.clone()
    });
    let Some(c) = c else { return false };
    if c.state() == AudioContextState::Suspended {
        if let Ok(p) = c.resume() {
            spawn(async { drop(wasm_bindgen_futures::JsFuture::from(p).await) })
        }
    }
    true
}
/// `high`: two short ones for a 5xx; else two falling notes for a ban.
pub fn beep(high: bool) {
    let Some(c) = CTX.with_borrow(|c| c.clone()).filter(|c| c.state() == AudioContextState::Running) else { return };
    let tone = |f0: f32, f1: Option<f32>, at: f64, dur: f64| -> Result<(), JsValue> {
        let (o, g, t) = (c.create_oscillator()?, c.create_gain()?, c.current_time() + at);
        o.set_type(if high { OscillatorType::Square } else { OscillatorType::Sine });
        o.frequency().set_value_at_time(f0, t)?;
        if let Some(f) = f1 {
            o.frequency().set_value_at_time(f, t + dur / 2.0)?;
        }
        g.gain().set_value_at_time(0.0001, t)?;
        g.gain().exponential_ramp_to_value_at_time(if high { 0.05 } else { 0.12 }, t + 0.012)?;
        g.gain().exponential_ramp_to_value_at_time(0.0001, t + dur)?;
        o.connect_with_audio_node(&g)?.connect_with_audio_node(&c.destination())?;
        o.start_with_when(t)?;
        o.stop_with_when(t + dur + 0.02)
    };
    let _ = if high { tone(880.0, None, 0.0, 0.11).and_then(|_| tone(880.0, None, 0.16, 0.11)) } else { tone(660.0, Some(440.0), 0.0, 0.3) };
}

// ---------- notifications ----------
fn can_notify() -> bool {
    js_sys::Reflect::has(&window(), &"Notification".into()).unwrap_or(false)
}
pub fn granted() -> bool {
    can_notify() && Notification::permission() == NotificationPermission::Granted
}
/// Asks for the permission: granted | denied | default | unsupported
pub async fn ask() -> String {
    if !can_notify() {
        return "unsupported".into();
    }
    if Notification::permission() == NotificationPermission::Default {
        if let Ok(p) = Notification::request_permission() {
            let _ = wasm_bindgen_futures::JsFuture::from(p).await;
        }
    }
    if granted() { "granted" } else { "denied" }.into()
}
/// A click on it opens the live log.
fn notify(title: &str, body: &str, tag: &str) {
    if !granted() {
        return;
    }
    let o = web_sys::NotificationOptions::new();
    o.set_body(body);
    o.set_tag(tag);
    o.set_icon("/static/favicon.svg");
    // some browsers allow notifications only from a service worker
    let Ok(n) = Notification::new_with_options(title, &o) else { return };
    let n2 = n.clone();
    listen(&n, "click", move |_| {
        let _ = window().focus();
        n2.close();
        go("canli", Value::Null)
    })
}

// ---------- what is worth one ----------
fn place(e: &Value) -> String {
    format!("{}{}", e.g("host").s(), e.g("path").s())
}
/// Every live event passes here.
pub fn check(e: &Value, f: &Flags) {
    let (sound, note) = st(|s| (s.sound && s.visible, s.notify));
    let e5 = e.g("st").f() >= 500.0;
    if sound && (e5 || f.ban_new) && !replay::on() && now_ms() - BEEP_AT.get() > 2500.0 {
        BEEP_AT.set(now_ms());
        beep(e5);
        let text = if e5 { format!("5xx · {} {}", e.g("st").text(), place(e)) } else { tf("live.alert.first_hit", &[("ip", &e.g("ip").s()), ("act", &act_name(e.g("act").s()))]) };
        show(&text, if e5 { "e5" } else { "deny" }, e)
    }
    if note && document().hidden() {
        note_check(e, f)
    }
}
fn show(text: &str, kind: &str, e: &Value) {
    let Some(d) = dom() else { return };
    let a = d.id("l-alert");
    a.txt(&format!("⚠ {} {text}", hms(e.g("ts"))));
    a.set_class_name(&format!("lv-alert {kind}"));
    a.hide(false);
    // reading the width starts the animation again
    d.panel.cls("lv-alarm", false);
    let _ = d.panel.offset_width();
    d.panel.cls("lv-alarm", true);
    OFF.with(|x| {
        x.set(8000, move || {
            a.hide(true);
            d.panel.cls("lv-alarm", false)
        })
    })
}
fn note_check(e: &Value, f: &Flags) {
    let (now, mut l) = (now_ms(), NOTES.get());
    if f.e5n >= 5 && now - l[0].at > 60_000.0 {
        l[0].at = now;
        NOTES.set(l);
        let body = tf("live.alert.e5_body", &[("n", &f.e5n), ("v", &format!("{} {}", e.g("st").text(), place(e)))]);
        return notify(&t("live.alert.e5_title"), &body, "hpm-5xx");
    }
    // an address that a rule stops already is no news
    if is_blocked(e.g("act").s()) || !(f.flood_new || f.sus_new) {
        return;
    }
    let i = if f.flood_new { 1 } else { 2 };
    if now - l[i].at < 15_000.0 {
        l[i].skipped += 1;
        return NOTES.set(l);
    }
    let more = if l[i].skipped > 0 { format!(" {}", tn("live.alert.more", l[i].skipped)) } else { String::new() };
    l[i] = Note { at: now, skipped: 0 };
    NOTES.set(l);
    let (ip, cc) = (e.g("ip").s(), e.g("cc").s());
    if f.flood_new {
        let body = format!("{ip} ({cc}, {}) · {} · {}{more}", e.g("asn").s(), tf("live.alert.flood_rate", &[("n", &FLOOD_N)]), place(e));
        notify(&t("live.alert.flood_title"), &body, "hpm-flood")
    } else {
        let what = signs(e).into_iter().map(sus_label).collect::<Vec<_>>().join(", ");
        notify(&t("live.alert.sus_title"), &format!("{ip} ({cc}) · {what} · {}{more}", place(e)), "hpm-sus")
    }
}
