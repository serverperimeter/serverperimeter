//! Session player: the requests of one session at their real distances, speeded up.
use super::html::*;
use super::page::last_sessions;
use super::st;
use crate::prelude::*;

struct Play {
    evs: Vec<Rc<Value>>,
    rows: Vec<HtmlElement>,
    pos: HtmlElement,
    clock: HtmlElement,
    at: Cell<usize>,
    /// Row marked last.
    shown: Cell<usize>,
    speed: Cell<f64>,
    on: Cell<bool>,
    next: Timer,
}
impl Play {
    fn show(&self) {
        let (k, old) = (self.at.get(), self.shown.replace(self.at.get()));
        for j in k.min(old)..=k.max(old) {
            if let Some(r) = self.rows.get(j) {
                r.cls("cur", j == k);
                r.cls("past", j < k);
            }
        }
        if let Some(r) = self.rows.get(k) {
            let o = web_sys::ScrollIntoViewOptions::new();
            o.set_block(web_sys::ScrollLogicalPosition::Nearest);
            r.scroll_into_view_with_scroll_into_view_options(&o);
        }
        self.pos.set_val(&k.to_string());
        let ts = |i: usize| self.evs[i].g("ts").f();
        self.clock.txt(&format!("{}/{} · +{}", k + 1, self.evs.len(), spanf(ts(k) - ts(0))));
    }
    fn step(self: &Rc<Self>) {
        self.next.clear();
        self.show();
        let k = self.at.get();
        if !self.on.get() || k + 1 >= self.evs.len() {
            return;
        }
        let gap = (self.evs[k + 1].g("ts").f() - self.evs[k].g("ts").f()) * 1000.0 / self.speed.get();
        let me = self.clone();
        self.next.set(gap.min(5000.0) as i32, move || {
            me.at.set(k + 1);
            me.step()
        });
    }
}

/// `i`: position in the table of sessions, newest first.
pub fn play_session(i: usize) {
    let s = st();
    let l = last_sessions(val(&s.p));
    let Some(x) = l.get(i) else { return };
    let (from, to) = (x.g("start").f(), x.g("end").f() + 0.001);
    let evs: Vec<Rc<Value>> = s.events.iter().filter(|e| (from..=to).contains(&e.g("ts").f())).cloned().collect();
    if evs.is_empty() {
        return toast_err(&t("ip.play.missing"));
    }
    let list = join(evs.iter().enumerate(), "", |(j, e)| {
        let act = act_tag(e);
        format!(
            "<div class=\"ipp-pl\" data-j=\"{j}\"><span class=\"mono mut\">{}</span> <span class=\"stc {}\">{}</span> {} <span class=\"mono\">{}{}</span>{}{act}</div>",
            hms(e.g("ts")),
            ev_class(e),
            ev(e.g("st")),
            ev(e.g("method")),
            ev(e.g("host")),
            ev(e.g("path")),
            if act.is_empty() { "" } else { " " }
        )
    });
    let speeds = join([1, 10, 60], "", |x| format!("<button type=\"button\" data-sp=\"{x}\" class=\"{}\">×{x}</button>", if x == 10 { "on" } else { "" }));
    let next = Timer::default();
    let stop = next.clone();
    let m = open_modal_with(
        &format!(
            "<h4>{} · {} → {} · {}</h4>
    <div class=\"ipp-tools\"><button type=\"button\" class=\"btn xs\" data-pp>{}</button><span class=\"seg sm\">{speeds}</span>
      <input type=\"range\" min=\"0\" max=\"{}\" value=\"0\" data-pos style=\"flex:1\"><span class=\"mono small\" data-clock></span></div>
    <div class=\"ipp-play\" data-list>{list}</div>
    <div class=\"dlg-foot\"><button type=\"button\" class=\"btn ghost\" data-x>{}</button></div>",
            t("ip.play.title"),
            hms(x.g("start")),
            hms(x.g("end")),
            tx!("ip.u.req_v", n = evs.len(), v = fmt(evs.len())),
            t("ip.play.pause"),
            evs.len() - 1,
            t("common.close")
        ),
        "",
        move || stop.clear(),
    );
    let p = Rc::new(Play {
        rows: m.dlg.qa(".ipp-pl"),
        pos: m.dlg.must("[data-pos]"),
        clock: m.dlg.must("[data-clock]"),
        evs,
        at: Cell::new(0),
        shown: Cell::new(0),
        speed: Cell::new(10.0),
        on: Cell::new(true),
        next,
    });
    let (b, q) = (m.dlg.must("[data-pp]"), p.clone());
    b.clone().on("click", move |_| {
        let on = !q.on.get();
        q.on.set(on);
        b.txt(&t(if on { "ip.play.pause" } else { "ip.play.play" }));
        if on && q.at.get() + 1 >= q.evs.len() {
            q.at.set(0)
        }
        q.step()
    });
    let btns = m.dlg.qa("[data-sp]");
    for b in &btns {
        let (b2, all, q) = (b.clone(), btns.clone(), p.clone());
        b.on("click", move |_| {
            q.speed.set(b2.data("sp").parse().unwrap_or(1.0));
            all.iter().for_each(|x| x.cls("on", *x == b2));
            q.step()
        });
    }
    let q = p.clone();
    p.pos.on("input", move |_| {
        q.at.set(q.pos.val().parse::<usize>().unwrap_or(0).min(q.evs.len() - 1));
        q.step()
    });
    p.step()
}
