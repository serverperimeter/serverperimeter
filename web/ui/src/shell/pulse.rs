//! Pulse strip of the top bar: every bar is a second; its height is the number of requests, the upper layers are blocked
//! (red), challenged (amber) and 5xx.
use super::kit::*;
use crate::prelude::*;
use crate::ws::{on_event, server_now};
use std::collections::BTreeMap;

/// Bar and gap in pixels.
const STEP: f64 = 4.0;

#[derive(Clone, Copy, Default)]
struct Sec {
    n: u32,
    deny: u32,
    chal: u32,
    e5: u32,
}
struct Colors {
    ok: String,
    deny: String,
    chal: String,
    e5: String,
}
#[derive(Default)]
struct S {
    secs: BTreeMap<i64, Sec>,
    colors: Option<Colors>,
    from: i64,
    hover: Option<i64>,
}
thread_local! {
    static S_: RefCell<S> = RefCell::default();
}

fn colors() -> Colors {
    let cs = window().get_computed_style(&root()).ok().flatten();
    let v = |k: &str| cs.as_ref().and_then(|c| c.get_property_value(k).ok()).unwrap_or_default().trim().to_string();
    Colors { ok: v("--acc"), deny: v("--deny"), chal: v("--chal"), e5: v("--e5") }
}
fn count(e: &Value) {
    let (act, st) = (e.g("act").s(), e.g("st").i());
    S_.with_borrow_mut(|s| {
        let b = s.secs.entry(e.g("ts").f().floor() as i64).or_default();
        b.n += 1;
        if act == "chal" {
            b.chal += 1
        } else if is_deny(act) || act == "rl" || st == 403 {
            b.deny += 1
        } else if st >= 500 {
            b.e5 += 1
        }
    })
}

fn draw(canvas: &HtmlCanvasElement, ctx: &web_sys::CanvasRenderingContext2d) {
    let dpr = Some(window().device_pixel_ratio()).filter(|d| *d > 0.0).unwrap_or(1.0);
    let (w, h) = (canvas.client_width() as f64, canvas.client_height() as f64);
    if w == 0.0 || h == 0.0 {
        return;
    }
    let (pw, ph) = ((w * dpr).round() as u32, (h * dpr).round() as u32);
    if canvas.width() != pw || canvas.height() != ph {
        canvas.set_width(pw);
        canvas.set_height(ph);
    }
    let _ = ctx.set_transform(dpr, 0.0, 0.0, dpr, 0.0, 0.0);
    ctx.clear_rect(0.0, 0.0, w, h);
    let bars = (w / STEP).floor();
    S_.with_borrow_mut(|s| {
        s.from = server_now().floor() as i64 - bars as i64 + 1;
        s.secs = s.secs.split_off(&(s.from - 2));
        let max = s.secs.range(s.from..).map(|x| x.1.n).max().unwrap_or(0).max(4);
        let scale = (h - 1.0) / max as f64;
        let c = s.colors.get_or_insert_with(colors);
        for (sec, b) in s.secs.range(s.from..s.from + bars as i64) {
            let x = (sec - s.from) as f64 * STEP + (w - bars * STEP);
            let mut y = h;
            let ok = b.n - b.deny - b.chal - b.e5;
            for (n, color, alpha) in [(ok, &c.ok, if s.hover == Some(*sec) { 0.95 } else { 0.5 }), (b.e5, &c.e5, 0.95), (b.chal, &c.chal, 0.95), (b.deny, &c.deny, 0.95)] {
                if n == 0 {
                    continue;
                }
                let hh = (n as f64 * scale).max(1.0);
                ctx.set_global_alpha(alpha);
                ctx.set_fill_style_str(color);
                ctx.fill_rect(x, y - hh, STEP - 1.0, hh);
                y -= hh;
            }
        }
    });
    ctx.set_global_alpha(1.0);
}

fn tip_html(sec: i64, b: Option<Sec>) -> String {
    let time = cat!("<b>", hms(sec), "</b><br>");
    let Some(b) = b else { return time + &t("core.pulse.none") };
    let part = |n: u32, cls: &str, text: &dyn Fn(String) -> String| when(n > 0, || cat!(" · <span class=\"", cls, "\">", text(fmt(n)), "</span>"));
    cat!(
        time,
        tf("core.n.requests", &[("n", &b.n), ("v", &fmt(b.n))]),
        part(b.deny, "c-deny", &|v| tf("core.pulse.blocked", &[("v", &v)])),
        part(b.chal, "c-chal", &|v| v + " challenge"),
        part(b.e5, "c-e5", &|v| v + " 5xx"),
    )
}

pub fn start(canvas: HtmlCanvasElement) {
    let Some(ctx) = canvas.get_context("2d").ok().flatten() else { return };
    let ctx: web_sys::CanvasRenderingContext2d = ctx.unchecked_into();
    on_event(|e, _| count(e));
    let c = canvas.clone();
    canvas.on("mousemove", move |e| {
        let r = c.get_bounding_client_rect();
        let bars = (r.width() / STEP).floor();
        let off = r.width() - bars * STEP;
        let at = ((e.mouse().client_x() as f64 - r.left() - off) / STEP).floor() as i64;
        let (sec, b) = S_.with_borrow_mut(|s| {
            let sec = s.from + at;
            s.hover = Some(sec);
            (sec, s.secs.get(&sec).copied())
        });
        tip::show(&tip_html(sec, b), e.mouse());
    });
    canvas.on("mouseleave", |_| {
        S_.with_borrow_mut(|s| s.hover = None);
        tip::hide()
    });
    draw(&canvas, &ctx);
    let (c, x) = (canvas.clone(), ctx.clone());
    Interval::default().set(1000, move || {
        if !document().hidden() {
            draw(&c, &x)
        }
    });
    listen(&window(), "resize", move |_| draw(&canvas, &ctx));
}
