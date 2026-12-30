//! The bar of the replay and the menu of recordings.
use super::state::{dom, st};
use super::{controls, marks, pops, range, replay, tn};
use crate::prelude::*;

pub async fn start(from: i64, to: i64, label: String) {
    let Some(d) = dom() else { return };
    let btn = d.id("l-replay");
    btn.disable(true);
    let r = replay::load(from, to).await;
    btn.disable(false);
    let tape = match r {
        Err(e) => return toast_err(&tf("live.replay.failed", &[("err", &e)])),
        Ok(t) if t.evs.is_empty() => return toast_err(&tf("liverow.mark.empty", &[("v", &label)])),
        Ok(t) => t,
    };
    let mut info = vec![tn("live.info.events", tape.evs.len()), label];
    if tape.truncated {
        info.push(t("live.replay.limit"));
    }
    info.push(t("live.replay.gaps"));
    let t0 = tape.t0;
    replay::put_in(tape);
    st(|s| s.f.cleared = 0.0);
    d.id("l-rp").hide(false);
    d.id("l-pause").disable(true);
    d.panel.cls("lv-replaying", true);
    d.id("l-rp-info").txt(&info.join(" · "));
    replay::seek(t0);
    replay::play()
}
pub fn stop() {
    replay::take_out();
    st(|s| s.f.cleared = 0.0);
    if let Some(d) = dom() {
        d.id("l-rp").hide(true);
        d.id("l-pause").disable(false);
        d.panel.cls("lv-replaying", false);
    }
    controls::set_paused(false)
}
pub fn paint() {
    let Some(d) = dom().filter(|_| replay::on()) else { return };
    d.id("l-rp-play").txt(&t(if replay::playing() { "live.replay.pause" } else { "live.replay.play" }));
    for b in d.el.qa("#l-rp-speed button") {
        controls::press(&b, b.data("v").parse() == Ok(replay::speed()))
    }
}
pub fn tick(tape: &replay::Tape, at: f64) {
    let Some(d) = dom() else { return };
    let pos = d.id("l-rp-pos");
    let v = (1000.0 * (at - tape.t0) / (tape.t1 - tape.t0).max(1.0)).round().to_string();
    if pos.val() != v && super::active().is_none_or(|a| a != *pos) {
        pos.set_val(&v)
    }
    pos.set("aria-valuetext", &hms(at));
    d.id("l-rp-time").txt(&format!("{} / {}", hms(at), hms(tape.t1)));
}
pub fn ended() {
    if let Some(d) = dom() {
        d.id("l-rp-info").txt(&t("live.replay.ended"))
    }
}

pub fn wire(root: &HtmlElement) {
    super::click(root, "#l-rp-play", replay::toggle);
    super::click(root, "#l-rp-exit", stop);
    root.must("#l-rp-speed").on("click", |e| {
        if let Some(b) = e.hit("button").filter(|_| replay::on()) {
            replay::set_speed(b.data("v").parse().unwrap_or(1.0))
        }
    });
    let pos = root.must("#l-rp-pos");
    let p = pos.clone();
    let seek = RafOnce::new(move || {
        if let Some(t) = replay::tape() {
            replay::seek(t.t0 + (t.t1 - t.t0) * p.val().parse().unwrap_or(0.0) / 1000.0)
        }
    });
    pos.on("input", move |_| seek.call());
}

/// The last minutes, the period on screen and the named recordings.
pub fn menu(btn: &HtmlElement) {
    if pops::toggled(btn) {
        return;
    }
    let b = |m: i32, l: &str| format!("<button type=\"button\" class=\"btn sm\" data-m=\"{m}\">{}</button>", t(l));
    let html = format!(
        "<div class=\"lv-popt\">{}</div>
    <div class=\"btnrow lv-popb\">{}{}{}</div>
    <div class=\"mut small lv-popb\">{}</div>
    <div class=\"lv-popt lv-poph\">{}</div><div data-marks>{}</div>",
        t("live.replay.menu_title"),
        b(5, "live.replay.last5"),
        b(15, "live.replay.last15"),
        b(0, "liverow.mark.period"),
        t("live.replay.note"),
        t("liverow.mark.title"),
        marks::html()
    );
    let Some(el) = pops::open(btn, &html, pops::Pop { label: t("liverow.mark.menu"), cls: "lv-pop-marks", ..Default::default() }) else { return };
    el.on("click", |e| {
        let Some(b) = e.hit("[data-m]") else { return };
        pops::close(false);
        let m: i64 = b.data("m").parse().unwrap_or(0);
        let now = crate::ws::server_now().floor() as i64;
        let r = range::range();
        spawn(if m > 0 { start(now - m * 60, now, tf("live.replay.last_min", &[("n", &m)])) } else { start(r.from, r.to, format!("{} – {}", hms(r.from), hms(r.to))) })
    });
    marks::wire(&el.must("[data-marks]"));
    el.must("[data-m]").focus_()
}
/// A recording was chosen.
pub fn play_mark(p: marks::Part, name: String) {
    pops::close(false);
    let label = if p.cut { format!("{name} · {}", t("liverow.mark.cut")) } else { name };
    spawn(start(p.from, p.to, label))
}
/// The button that says a recording is running.
pub fn paint_rec() {
    let Some(b) = dom().map(|d| d.id("l-rec")) else { return };
    let m = marks::running();
    b.hide(m.is_none());
    let Some(m) = m else { return };
    let w = crate::shell::can_write();
    b.disable(!w);
    b.txt(&tf("liverow.mark.running", &[("v", &spanf((crate::ws::server_now() - m.g("from").f()).max(0.0)))]));
    b.set("title", &tf(if w { "liverow.mark.running_tip" } else { "liverow.mark.running_ro" }, &[("name", &marks::name(&m))]));
}
