//! IPv4 /24 map on a Hilbert curve (canvas). The 2^24 blocks fill a grid of 4096 × 4096; every /8 is a square of 256 × 256.
use super::zoom::{context, Zoom};
use super::{color, fit_canvas, mix};
use crate::prelude::*;
use std::cell::OnceCell;
use std::f64::consts::PI;

const N: u32 = 4096;
type Corners = Vec<(u16, u16)>;

pub fn d2xy(d: u32) -> (u32, u32) {
    let (mut x, mut y, mut t, mut s) = (0, 0, d, 1);
    while s < N {
        let rx = 1 & (t >> 1);
        let ry = 1 & (t ^ rx);
        if ry == 0 {
            if rx == 1 {
                (x, y) = (s - 1 - x, s - 1 - y);
            }
            (x, y) = (y, x);
        }
        x += s * rx;
        y += s * ry;
        t >>= 2;
        s *= 2;
    }
    (x, y)
}
thread_local! {
    /// Upper left corners of every /8 and every /16, computed when first needed.
    static EIGHT: OnceCell<Corners> = const { OnceCell::new() };
    static SIXTEEN: OnceCell<Corners> = const { OnceCell::new() };
}
fn corners(n: u32, shift: u32, mask: u32) -> Corners {
    (0..n).map(|i| d2xy(i << shift)).map(|(x, y)| ((x & !mask) as u16, (y & !mask) as u16)).collect()
}
/// "1.2.3.4" or "1.2.3.0/24" as the number of its /24
pub fn parse_net24(s: &str) -> Option<u32> {
    let (a, bits) = s.split_once('/').unwrap_or((s, "0"));
    let short = |p: &str| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit());
    let p: Vec<&str> = a.split('.').collect();
    if p.len() != 4 || !short(bits) || !p.iter().all(|x| short(x) && x.len() <= 3) {
        return None;
    }
    p[..3].iter().try_fold(0, |n, x| x.parse::<u8>().ok().map(|b| n << 8 | b as u32))
}

struct Block {
    x: f64,
    y: f64,
    n: f64,
    blocked: f64,
    data: Value,
}
struct Inner {
    el: HtmlElement,
    canvas: HtmlCanvasElement,
    size: Cell<f64>,
    blocks: RefCell<Vec<Block>>,
    hover: Cell<Option<usize>>,
    zoom: RefCell<Option<Zoom>>,
}
/// charts/hilbert.js createHilbert. Nothing is drawn before the first `resize` (the JS `init`).
#[derive(Clone)]
pub struct Hilbert(Rc<Inner>);
impl Hilbert {
    /// `on_pick` gets the block: {net, n, blocked, cc, asn, …}
    pub fn new(el: &HtmlElement, on_pick: impl Fn(&Value) + 'static) -> Hilbert {
        let canvas: HtmlCanvasElement = create("canvas", "hil").unchecked_into();
        canvas.set("aria-label", &t("dash.chart.hilbert_label"));
        el.add(&canvas);
        let h = Hilbert(Rc::new(Inner { el: el.clone(), canvas: canvas.clone(), size: Cell::new(0.0), blocks: RefCell::default(), hover: Cell::new(None), zoom: RefCell::new(None) }));
        let me = h.clone();
        let z = Zoom::attach(canvas.unchecked_ref(), 1.0, 256.0, move |_, _, _| me.draw());
        *h.0.zoom.borrow_mut() = Some(z);
        let me = h.clone();
        canvas.on("mousemove", move |e| {
            let b = me.find(e.mouse());
            if me.0.hover.replace(b) != b {
                me.draw()
            }
            let html = b.and_then(|i| me.0.blocks.borrow().get(i).map(describe));
            me.0.canvas.css("cursor", if html.is_some() { "pointer" } else { "grab" });
            match html {
                Some(s) => tip::show(&s, e.mouse()),
                None => tip::hide(),
            }
        });
        let me = h.clone();
        canvas.on("mouseleave", move |_| {
            me.0.hover.set(None);
            tip::hide();
            me.draw()
        });
        let me = h.clone();
        // the zoom swallows the click after a drag
        canvas.on("click", move |e| {
            let b = me.find(e.mouse()).and_then(|i| me.0.blocks.borrow().get(i).map(|b| b.data.clone()));
            if let Some(b) = b {
                tip::hide();
                on_pick(&b)
            }
        });
        h
    }
    /// Blocks: [{net, n, blocked, cc, asn}]
    pub fn set(&self, data: &Value) {
        let mut l: Vec<Block> = data
            .arr()
            .iter()
            .filter_map(|v| {
                let d = parse_net24(&v.g("net").text())?;
                let ((x, y), mut data) = (d2xy(d), v.clone());
                data["net"] = format!("{}.{}.{}.0/24", d >> 16, d >> 8 & 255, d & 255).into();
                Some(Block { x: x as f64, y: y as f64, n: v.g("n").f(), blocked: v.g("blocked").f(), data })
            })
            .collect();
        l.sort_by(|a, b| a.n.total_cmp(&b.n));
        let hover = self.0.hover.get().and_then(|i| self.0.blocks.borrow().get(i).map(|b| (b.x, b.y)));
        self.0.hover.set(hover.and_then(|p| l.iter().position(|b| (b.x, b.y) == p)));
        *self.0.blocks.borrow_mut() = l;
        self.draw()
    }
    pub fn count(&self) -> usize {
        self.0.blocks.borrow().len()
    }
    pub fn zoom_by(&self, f: f64) {
        self.zoom().glide_by(200.0, f)
    }
    pub fn reset(&self) {
        self.zoom().glide_in(200.0, 1.0, 0.0, 0.0)
    }
    pub fn resize(&self) {
        let s = (self.0.el.client_width() as f64).min(680.0).max(240.0);
        self.0.size.set(s);
        self.zoom().limit(s, s);
        fit_canvas(&self.0.canvas, s, s);
        self.draw()
    }
    fn zoom(&self) -> Zoom {
        self.0.zoom.borrow().clone().expect("zoom")
    }
    /// Block under the mouse, or the nearest one within 7 px.
    fn find(&self, e: &MouseEvent) -> Option<usize> {
        let r = self.0.canvas.get_bounding_client_rect();
        let (k, tx, ty) = self.zoom().get();
        let cell = self.0.size.get() / N as f64 * k;
        if cell <= 0.0 {
            return None;
        }
        let gx = (e.client_x() as f64 - r.left() - tx) / cell - 0.5;
        let gy = (e.client_y() as f64 - r.top() - ty) / cell - 0.5;
        let far = (7.0 / cell).max(0.75).powi(2);
        let d = |b: &Block| (b.x - gx).powi(2) + (b.y - gy).powi(2);
        self.0.blocks.borrow().iter().map(d).enumerate().filter(|x| x.1 < far).min_by(|a, b| a.1.total_cmp(&b.1)).map(|x| x.0)
    }
    fn draw(&self) {
        let s = self.0.size.get();
        if s == 0.0 {
            return;
        }
        let ctx = context(&self.0.canvas);
        let ratio = self.0.canvas.width() as f64 / s;
        let _ = ctx.set_transform(ratio, 0.0, 0.0, ratio, 0.0, 0.0);
        ctx.set_fill_style_str(&color("bg"));
        ctx.fill_rect(0.0, 0.0, s, s);
        let (k, tx, ty) = self.zoom().get();
        let cell = s / N as f64 * k;
        let (x, y) = (|g: f64| tx + g * cell, |g: f64| ty + g * cell);
        let away = |px: f64, py: f64, size: f64| px > s || py > s || px + size < 0.0 || py + size < 0.0;
        // grid of the /8 squares, and of the /16 squares once they are large enough
        let (sq8, sq16) = (256.0 * cell, 16.0 * cell);
        ctx.set_line_width(1.0);
        let grid = |name: &str, n: f64, size: f64| {
            ctx.set_stroke_style_str(&color(name));
            ctx.begin_path();
            for (at, down) in [(tx, true), (ty, false)] {
                let (a, b) = ((-at / size - 1.0).ceil().max(0.0), ((s - at) / size + 1.0).floor().min(n));
                let mut i = a;
                while i <= b {
                    let p = (at + i * size).round() + 0.5;
                    if down {
                        ctx.move_to(p, 0.0);
                        ctx.line_to(p, s);
                    } else {
                        ctx.move_to(0.0, p);
                        ctx.line_to(s, p);
                    }
                    i += 1.0;
                }
            }
            ctx.stroke();
        };
        grid("line", 16.0, sq8);
        if sq16 >= 6.0 {
            grid("bg3", 256.0, sq16);
        }
        let size = cell.max(2.0);
        let off = ((2.0 - cell) / 2.0).max(0.0);
        let (fine, deny) = (color("acc"), color("deny"));
        let blocks = self.0.blocks.borrow();
        let ln = (blocks.iter().map(|b| b.n).fold(1.0, f64::max) + 1.0).ln();
        let mut last = -1.0;
        for b in blocks.iter() {
            let (px, py) = (x(b.x) - off, y(b.y) - off);
            if away(px, py, size) {
                continue;
            }
            let share = if b.n > 0.0 { b.blocked / b.n } else { 0.0 };
            if share != last {
                ctx.set_fill_style_str(&if share > 0.0 { mix(&fine, &deny, (0.35 + share * 0.65).min(1.0)) } else { fine.clone() });
                last = share;
            }
            ctx.set_global_alpha(0.35 + 0.65 * ((b.n + 1.0).ln() / ln));
            ctx.fill_rect(px, py, size, size);
        }
        ctx.set_global_alpha(1.0);
        if sq8 >= 22.0 {
            let font = window().get_computed_style(&body()).ok().flatten().and_then(|c| c.get_property_value("font-family").ok()).unwrap_or_default();
            ctx.set_font(&format!("11px {font}"));
            ctx.set_text_baseline("top");
            ctx.set_fill_style_str(&color("dim"));
            EIGHT.with(|l| {
                for (a, c) in l.get_or_init(|| corners(256, 16, 255)).iter().enumerate() {
                    let (px, py) = (x(c.0 as f64) + 3.0, y(c.1 as f64) + 2.0);
                    if !away(px, py, sq8) {
                        let _ = ctx.fill_text(&if sq16 >= 30.0 { format!("{a}.x") } else { a.to_string() }, px, py);
                    }
                }
            });
        }
        if sq16 >= 34.0 {
            ctx.set_fill_style_str(&color("mut"));
            SIXTEEN.with(|l| {
                for (i, c) in l.get_or_init(|| corners(65536, 8, 15)).iter().enumerate() {
                    let (px, py) = (x(c.0 as f64) + 2.0, y(c.1 as f64) + 13.0);
                    if !away(px, py, sq16) {
                        let _ = ctx.fill_text(&format!("{}.{}", i >> 8, i & 255), px, py);
                    }
                }
            });
        }
        if let Some(b) = self.0.hover.get().and_then(|i| blocks.get(i)) {
            ctx.set_stroke_style_str(&color("fg"));
            ctx.set_line_width(1.5);
            let hs = (cell + 4.0).max(8.0);
            ctx.stroke_rect(x(b.x) + cell / 2.0 - hs / 2.0, y(b.y) + cell / 2.0 - hs / 2.0, hs, hs);
        }
    }
}
fn describe(b: &Block) -> String {
    let (cc, asn) = (b.data.g("cc").text(), b.data.g("asn").text());
    let or = |s: &str| if s.is_empty() { "—".to_string() } else { esc(s) };
    format!(
        "<div class=\"tt-h mono\">{}</div><div class=\"tt-row\">{}<b>{}</b></div><div class=\"tt-row\">{}<b class=\"{}\">{} · {}</b></div><div class=\"tt-row\">{}<b>{} {}</b></div><div class=\"tt-row\">ASN<b>{}</b></div><div class=\"mut small\">{}</div>",
        ev(b.data.g("net")),
        t("dash.w.requests"),
        fmt(b.n),
        t("dash.w.blocked"),
        if b.blocked > 0.0 { "c-deny" } else { "" },
        fmt(b.blocked),
        pct(if b.n > 0.0 { 100.0 * b.blocked / b.n } else { 0.0 }),
        t("dash.w.country"),
        or(&cc),
        if cc.is_empty() { String::new() } else { esc(cc_name(&cc)) },
        or(&asn),
        t("dash.chart.click_ban24")
    )
}
/// A full turn, for canvas arcs.
pub(super) const TURN: f64 = 2.0 * PI;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn curve_has_no_gaps() {
        let mut last = d2xy(0);
        for d in 1..70_000 {
            let p = d2xy(d);
            assert_eq!(p.0.abs_diff(last.0) + p.1.abs_diff(last.1), 1, "{d}");
            last = p;
        }
        assert_eq!(corners(256, 16, 255).iter().collect::<std::collections::HashSet<_>>().len(), 256);
    }
    #[test]
    fn blocks() {
        assert_eq!(parse_net24("1.2.3.0/24"), Some(66051));
        assert_eq!(parse_net24("1.2.3.4"), Some(66051));
        for bad in ["", "1.2.3", "256.1.1.1", "1.2.3.4/", "::1", "1.2.3.x"] {
            assert_eq!(parse_net24(bad), None, "{bad}");
        }
    }
}
