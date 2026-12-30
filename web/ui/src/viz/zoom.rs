//! Wheel, drag and pinch zoom as d3-zoom, and canvas sizes.
use crate::dom::*;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use wasm_bindgen::JsCast;

type View = (f64, f64, f64);

/// Sets size for the screen's pixel ratio and returns the context, scaled to CSS pixels (fitCanvas).
pub fn fit_canvas(c: &HtmlCanvasElement, w: f64, h: f64) -> web_sys::CanvasRenderingContext2d {
    let ratio = Some(window().device_pixel_ratio()).filter(|r| *r > 0.0).unwrap_or(1.0).min(2.0);
    c.css("width", &format!("{w}px"));
    c.css("height", &format!("{h}px"));
    let (pw, ph) = ((w * ratio).round() as u32, (h * ratio).round() as u32);
    if (c.width(), c.height()) != (pw, ph) {
        c.set_width(pw);
        c.set_height(ph);
    }
    let x = context(c);
    let _ = x.set_transform(ratio, 0.0, 0.0, ratio, 0.0, 0.0);
    x
}
pub(super) fn context(c: &HtmlCanvasElement) -> web_sys::CanvasRenderingContext2d {
    c.get_context("2d").ok().flatten().expect("2d context").unchecked_into()
}
pub(super) fn ease(t: f64) -> f64 {
    let t = t * 2.0;
    if t <= 1.0 { t * t * t / 2.0 } else { ((t - 2.0).powi(3) + 2.0) / 2.0 }
}
/// Calls `f` every frame with the eased share of `ms` that has passed; ends at 1 or when `f` returns false.
pub(super) fn animate(ms: f64, mut f: impl FnMut(f64) -> bool + 'static) {
    let start = now_ms();
    fn step(start: f64, ms: f64, mut f: Box<dyn FnMut(f64) -> bool>) {
        let t = if ms > 0.0 { ((now_ms() - start) / ms).clamp(0.0, 1.0) } else { 1.0 };
        if f(ease(t)) && t < 1.0 {
            raf(move |_| step(start, ms, f));
        }
    }
    raf(move |_| step(start, ms, Box::new(move |t| f(t))));
}

struct Inner {
    el: HtmlElement,
    min: f64,
    max: f64,
    view: Cell<View>,
    f: Box<dyn Fn(f64, f64, f64)>,
    /// The picture may not leave this size (translateExtent = extent).
    limit: Cell<Option<(f64, f64)>>,
    accept: RefCell<Option<Rc<dyn Fn(&Event) -> bool>>>,
    /// Counts gestures and animations: a new one ends the one before.
    turn: Cell<u32>,
    wheel: Timer,
    /// Point of the wheel gesture: on the element and in the picture.
    wheel_at: Cell<((f64, f64), (f64, f64))>,
    fingers: RefCell<Vec<Finger>>,
}
/// identifier, place, point of the picture below it
#[derive(Clone, Copy)]
struct Finger {
    id: i32,
    p: (f64, f64),
    at: (f64, f64),
}
/// Wheel, drag and pinch zoom on an element; `f` gets (k, x, y).
#[derive(Clone)]
pub struct Zoom(Rc<Inner>);
impl Zoom {
    pub fn attach(el: &HtmlElement, min: f64, max: f64, f: impl Fn(f64, f64, f64) + 'static) -> Zoom {
        let z = Zoom(Rc::new(Inner {
            el: el.clone(),
            min,
            max,
            view: Cell::new((1.0, 0.0, 0.0)),
            f: Box::new(f),
            limit: Cell::new(None),
            accept: RefCell::new(None),
            turn: Cell::new(0),
            wheel: Timer::default(),
            wheel_at: Cell::new(((0.0, 0.0), (0.0, 0.0))),
            fingers: RefCell::default(),
        }));
        el.css("-webkit-tap-highlight-color", "rgba(0,0,0,0)");
        let z1 = z.clone();
        el.on("wheel", move |e| z1.wheeled(&e));
        let z1 = z.clone();
        el.on("mousedown", move |e| z1.pressed(&e));
        for ev in ["touchstart", "touchmove", "touchend", "touchcancel"] {
            let z1 = z.clone();
            el.on(ev, move |e| z1.touched(&e));
        }
        z
    }
    pub fn get(&self) -> (f64, f64, f64) {
        self.0.view.get()
    }
    pub fn set(&self, k: f64, x: f64, y: f64) {
        self.0.turn.set(self.0.turn.get() + 1);
        self.put((k, x, y));
    }
    /// Animated, as `selection.transition().call(zoom.transform)`
    pub fn glide(&self, k: f64, x: f64, y: f64) {
        self.glide_in(250.0, k, x, y)
    }
    pub fn glide_in(&self, ms: f64, k: f64, x: f64, y: f64) {
        let turn = self.0.turn.get() + 1;
        self.0.turn.set(turn);
        let (w, h) = self.size();
        let (c, a) = ((w / 2.0, h / 2.0), self.get());
        let mid = |v: View| ((c.0 - v.1) / v.0, (c.1 - v.2) / v.0, w.max(h) / v.0);
        let go = path_of_view(mid(a), mid((k, x, y)));
        let z = self.clone();
        animate(ms, move |t| {
            if z.0.turn.get() != turn || !z.0.el.is_connected() {
                return false;
            }
            z.put(if t >= 1.0 {
                (k, x, y)
            } else {
                let l = go(t);
                let k = w.max(h) / l.2;
                (k, c.0 - l.0 * k, c.1 - l.1 * k)
            });
            true
        });
    }
    /// `zoom.scaleBy(f)` around the middle, animated.
    pub fn glide_by(&self, ms: f64, f: f64) {
        let (w, h) = self.size();
        let v = self.get();
        let k = (v.0 * f).clamp(self.0.min, self.0.max);
        let c = (w / 2.0, h / 2.0);
        let v = self.kept(at_point(k, c, back(v, c)));
        self.glide_in(ms, v.0, v.1, v.2)
    }
    /// Keeps a picture of this size inside the element (extent and translateExtent).
    pub fn limit(&self, w: f64, h: f64) {
        self.0.limit.set(Some((w, h)))
    }
    /// Which wheel, mouse and touch events start a gesture (`zoom.filter`).
    pub fn accept(&self, f: impl Fn(&Event) -> bool + 'static) {
        *self.0.accept.borrow_mut() = Some(Rc::new(f))
    }

    fn put(&self, v: View) {
        self.0.view.set(v);
        (self.0.f)(v.0, v.1, v.2)
    }
    fn size(&self) -> (f64, f64) {
        self.0.limit.get().unwrap_or((self.0.el.client_width() as f64, self.0.el.client_height() as f64))
    }
    fn kept(&self, v: View) -> View {
        match self.0.limit.get() {
            None => v,
            Some((w, h)) => (v.0, keep(v.0, v.1, w), keep(v.0, v.2, h)),
        }
    }
    fn takes(&self, e: &Event) -> bool {
        let f = self.0.accept.borrow().clone();
        f.is_none_or(|f| f(e))
    }
    fn place(&self, cx: f64, cy: f64) -> (f64, f64) {
        let r = self.0.el.get_bounding_client_rect();
        (cx - r.left() - self.0.el.client_left() as f64, cy - r.top() - self.0.el.client_top() as f64)
    }
    fn wheeled(&self, e: &Event) {
        if !self.takes(e) {
            return;
        }
        let w: &web_sys::WheelEvent = e.unchecked_ref();
        let unit = match w.delta_mode() {
            1 => 0.05,
            0 => 0.002,
            _ => 1.0,
        };
        let v = self.get();
        let k = (v.0 * 2f64.powf(-w.delta_y() * unit * if w.ctrl_key() { 10.0 } else { 1.0 })).clamp(self.0.min, self.0.max);
        let p = self.place(w.client_x() as f64, w.client_y() as f64);
        if self.0.wheel.pending() {
            if self.0.wheel_at.get().0 != p {
                self.0.wheel_at.set((p, back(v, p)));
            }
        } else if k == v.0 {
            return; // at the limit the page scrolls
        } else {
            self.0.wheel_at.set((p, back(v, p)));
        }
        self.0.turn.set(self.0.turn.get() + 1);
        e.prevent_default();
        e.stop_immediate_propagation();
        self.0.wheel.set(150, || {});
        let (p, at) = self.0.wheel_at.get();
        self.put(self.kept(at_point(k, p, at)));
    }
    fn pressed(&self, e: &Event) {
        let m = e.mouse();
        if m.button() != 0 || m.ctrl_key() || !self.takes(e) {
            return;
        }
        e.stop_immediate_propagation();
        self.0.turn.set(self.0.turn.get() + 1);
        let start = (m.client_x(), m.client_y());
        let grip = back(self.get(), self.place(start.0 as f64, start.1 as f64));
        let z = self.clone();
        drag_mouse(start, move |x, y| z.put(z.kept(at_point(z.get().0, z.place(x, y), grip))), || {});
    }
    fn touched(&self, e: &Event) {
        let t: &web_sys::TouchEvent = e.unchecked_ref();
        let kind = e.type_();
        let l = t.changed_touches();
        let changed = (0..l.length()).filter_map(|i| l.get(i)).map(|t| (t.identifier(), self.place(t.client_x() as f64, t.client_y() as f64)));
        let v = self.get();
        match kind.as_str() {
            "touchstart" => {
                if !self.takes(e) {
                    return;
                }
                self.0.turn.set(self.0.turn.get() + 1);
                let mut f = self.0.fingers.borrow_mut();
                if t.touches().length() == l.length() {
                    f.clear(); // no finger was left on the screen
                }
                for (id, p) in changed {
                    if f.len() < 2 {
                        f.push(Finger { id, p, at: back(v, p) });
                    }
                }
                e.stop_immediate_propagation();
            }
            "touchmove" => {
                let next = {
                    let mut f = self.0.fingers.borrow_mut();
                    for (id, p) in changed {
                        f.iter_mut().filter(|x| x.id == id).for_each(|x| x.p = p);
                    }
                    match f.as_slice() {
                        [] => return,
                        [a] => at_point(v.0, a.p, a.at),
                        [a, b, ..] => {
                            let far = |a: (f64, f64), b: (f64, f64)| (a.0 - b.0).hypot(a.1 - b.1);
                            let mid = |a: (f64, f64), b: (f64, f64)| ((a.0 + b.0) / 2.0, (a.1 + b.1) / 2.0);
                            let d = far(a.at, b.at);
                            let k = if d > 0.0 { (far(a.p, b.p) / d).clamp(self.0.min, self.0.max) } else { v.0 };
                            at_point(k, mid(a.p, b.p), mid(a.at, b.at))
                        }
                    }
                };
                e.prevent_default();
                e.stop_immediate_propagation();
                self.put(self.kept(next));
            }
            _ => {
                let mut f = self.0.fingers.borrow_mut();
                let gone: Vec<i32> = changed.map(|c| c.0).collect();
                f.retain(|x| !gone.contains(&x.id));
                f.iter_mut().for_each(|x| x.at = back(v, x.p));
                e.stop_immediate_propagation();
            }
        }
    }
}
/// Point of the picture under `p`.
pub(super) fn back(v: View, p: (f64, f64)) -> (f64, f64) {
    ((p.0 - v.1) / v.0, (p.1 - v.2) / v.0)
}
/// View of scale `k` with `at` of the picture under `p`.
fn at_point(k: f64, p: (f64, f64), at: (f64, f64)) -> View {
    (k, p.0 - at.0 * k, p.1 - at.1 * k)
}
/// d3's defaultConstrain in one direction, for an extent and a picture of `w`.
fn keep(k: f64, x: f64, w: f64) -> f64 {
    let (d0, d1) = (-x / k, (w - x) / k - w);
    x + k * if d1 > d0 { (d0 + d1) / 2.0 } else if d0 < 0.0 { d0 } else { d1.max(0.0) }
}

/// Follows the pressed mouse over the whole window. `mv` gets client coordinates. After a real move the click that
/// follows is swallowed, and nothing is selected meanwhile, as in d3-drag.
pub(super) fn drag_mouse(start: (i32, i32), mv: impl Fn(f64, f64) + 'static, end: impl FnOnce() + 'static) {
    let w = window();
    let subs: Rc<RefCell<Vec<Listener>>> = Rc::default();
    let moved = Rc::new(Cell::new(false));
    let style = root().style();
    let before = style.get_property_value("user-select").unwrap_or_default();
    let _ = style.set_property("user-select", "none");
    let (s, m, end) = (subs.clone(), moved.clone(), RefCell::new(Some(end)));
    let l = [
        Listener::new(&w, "mousemove", true, move |e| {
            let e = e.mouse();
            if (e.client_x() - start.0).pow(2) + (e.client_y() - start.1).pow(2) > 16 {
                m.set(true);
            }
            e.prevent_default();
            e.stop_immediate_propagation();
            mv(e.client_x() as f64, e.client_y() as f64)
        }),
        Listener::new(&w, "dragstart", true, |e| e.prevent_default()),
        Listener::new(&w, "mouseup", true, move |e| {
            let Some(end) = end.borrow_mut().take() else { return };
            s.borrow().iter().for_each(Listener::off);
            let _ = root().style().set_property("user-select", &before);
            if moved.get() {
                let l = Rc::new(Listener::new(&window(), "click", true, |e| {
                    e.prevent_default();
                    e.stop_immediate_propagation();
                }));
                after(0, move || l.off());
            }
            e.stop_immediate_propagation();
            end()
        }),
    ];
    subs.borrow_mut().extend(l);
}

/// d3.interpolateZoom between two views (middle and width): van Wijk's smooth path.
fn path_of_view(a: (f64, f64, f64), b: (f64, f64, f64)) -> impl Fn(f64) -> (f64, f64, f64) {
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let d2 = dx * dx + dy * dy;
    let d1 = d2.sqrt();
    let near = d2 < 1e-12;
    let r = |w: f64, s: f64| {
        let b = (b.2 * b.2 - a.2 * a.2 + s * 4.0 * d2) / (2.0 * w * 2.0 * d1);
        ((b * b + 1.0).sqrt() - b).ln()
    };
    let (r0, r1) = if near { (0.0, (b.2 / a.2).ln()) } else { (r(a.2, 1.0), r(b.2, -1.0)) };
    move |t| {
        if near {
            return (a.0 + t * dx, a.1 + t * dy, a.2 * (r1 * t).exp());
        }
        let s = r0 + t * (r1 - r0);
        let u = a.2 / (2.0 * d1) * (r0.cosh() * s.tanh() - r0.sinh());
        (a.0 + u * dx, a.1 + u * dy, a.2 * r0.cosh() / s.cosh())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn view_path_as_d3() {
        let p = path_of_view((30., 30., 40.), (135., 85., 60.));
        for (t, w) in [(0.25, (40.117580129377984, 35.299684829674185, 81.76932053638562)), (0.5, (72., 52., 126.04761005270991)), (0.9, (129.64847841468304, 82.19682202673873, 78.84426494905544))] {
            let v = p(t);
            assert!((v.0 - w.0).abs() + (v.1 - w.1).abs() + (v.2 - w.2).abs() < 1e-6, "{v:?}");
        }
        assert_eq!(path_of_view((1., 1., 10.), (1., 1., 20.))(1.0).2.round(), 20.0);
        assert!((ease(0.3) - 0.108).abs() < 1e-12);
    }
    #[test]
    fn picture_stays_inside() {
        assert_eq!(keep(2.0, 50.0, 100.0), 0.0);
        assert_eq!(keep(2.0, -150.0, 100.0), -100.0);
        assert_eq!(keep(2.0, -40.0, 100.0), -40.0);
        let v = at_point(3.0, (10.0, 20.0), back((2.0, 5.0, 6.0), (10.0, 20.0)));
        assert_eq!(back(v, (10.0, 20.0)), back((2.0, 5.0, 6.0), (10.0, 20.0)));
    }
}
