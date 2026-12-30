//! Choosing a range on the x axis with the mouse or a finger, as d3.brushX.
use super::zoom::drag_mouse;
use crate::prelude::*;

const HANDLE: f64 = 6.0;
type Range = (f64, f64);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Grip {
    /// The whole selection.
    Move,
    West,
    East,
}
/// A gesture: where it began and what the selection was then.
#[derive(Clone, Copy)]
struct Grab {
    grip: Grip,
    from: f64,
    was: Range,
}
impl Grab {
    /// Selection while the pointer is at `x`; `both`: grows on both sides (Alt).
    fn at(&self, x: f64, (w, e): Range, both: bool) -> Range {
        let (a, b) = self.was;
        let d = x - self.from;
        let (a, b) = match self.grip {
            Grip::Move => {
                let d = d.min(e - b).max(w - a);
                (a + d, b + d)
            }
            g => {
                let s = if g == Grip::West { -1.0 } else { 1.0 };
                let west = if g == Grip::West || both { (a + if both { -d * s } else { d }).clamp(w, e) } else { a };
                let east = if g == Grip::East || both { (b + d * s).clamp(w, e) } else { b };
                (west, east)
            }
        };
        (a.min(b), a.max(b))
    }
}
struct Inner {
    svg: HtmlElement,
    g: HtmlElement,
    /// x0, y0, x1, y1
    area: Cell<[f64; 4]>,
    sel: Cell<Option<Range>>,
    grab: Cell<Option<Grab>>,
    end: Box<dyn Fn(Option<Range>)>,
}
#[derive(Clone)]
pub struct Brush(Rc<Inner>);
impl Brush {
    /// `g` is an empty group of `svg`; `end` gets the range in pixels once the user lets go, None: nothing chosen.
    pub fn new(svg: &HtmlElement, g: &HtmlElement, end: impl Fn(Option<Range>) + 'static) -> Brush {
        g.set("fill", "none");
        g.set("pointer-events", "all");
        g.css("touch-action", "none");
        g.css("-webkit-tap-highlight-color", "rgba(0, 0, 0, 0)");
        g.html(concat!(
            "<rect class=\"overlay\" pointer-events=\"all\" cursor=\"crosshair\"></rect>",
            "<rect class=\"selection\" cursor=\"move\" fill=\"#777\" fill-opacity=\"0.3\" stroke=\"#fff\" shape-rendering=\"crispEdges\" style=\"display:none\"></rect>",
            "<rect class=\"handle handle--w\" cursor=\"ew-resize\" style=\"display:none\"></rect>",
            "<rect class=\"handle handle--e\" cursor=\"ew-resize\" style=\"display:none\"></rect>"
        ));
        let b = Brush(Rc::new(Inner { svg: svg.clone(), g: g.clone(), area: Cell::default(), sel: Cell::default(), grab: Cell::default(), end: Box::new(end) }));
        let me = b.clone();
        g.on("mousedown", move |e| {
            let m = e.mouse();
            if m.button() != 0 || m.ctrl_key() || me.0.grab.get().is_some() {
                return;
            }
            e.stop_immediate_propagation();
            me.begin(&e, m.client_x() as f64, m.meta_key());
            let (mv, up, both) = (me.clone(), me.clone(), m.alt_key());
            drag_mouse((m.client_x(), m.client_y()), move |x, _| mv.follow(x, both), move || up.finish());
        });
        for ev in ["touchstart", "touchmove", "touchend", "touchcancel"] {
            let me = b.clone();
            g.on(ev, move |e| {
                let t: &web_sys::TouchEvent = e.unchecked_ref();
                e.stop_immediate_propagation();
                let x = t.touches().get(0).map(|t| t.client_x() as f64);
                match (ev, x) {
                    ("touchstart", Some(x)) if me.0.grab.get().is_none() => me.begin(&e, x, false),
                    ("touchmove", Some(x)) => {
                        e.prevent_default();
                        me.follow(x, false)
                    }
                    ("touchend" | "touchcancel", _) if me.0.grab.get().is_some() => me.finish(),
                    _ => {}
                }
            });
        }
        b
    }
    pub fn area(&self, x0: f64, y0: f64, x1: f64, y1: f64) {
        self.0.area.set([x0, y0, x1, y1]);
        let o = self.0.g.must(".overlay");
        for (k, v) in [("x", x0), ("y", y0), ("width", x1 - x0), ("height", y1 - y0)] {
            o.set(k, &v.to_string());
        }
        self.draw();
    }
    /// Shows a range without telling `end`; does nothing while the user is choosing one.
    pub fn put(&self, r: Option<Range>) {
        if self.0.grab.get().is_none() {
            self.0.sel.set(r);
            self.draw();
        }
    }
    fn x(&self, client: f64) -> f64 {
        client - self.0.svg.get_bounding_client_rect().left()
    }
    fn begin(&self, e: &Event, client: f64, fresh: bool) {
        let [x0, _, x1, _] = self.0.area.get();
        let x = self.x(client);
        let on = |c: &str| !fresh && e.hit(c).is_some();
        let old = self.0.sel.get();
        let grab = match old {
            Some(was) if on(".selection") => Grab { grip: Grip::Move, from: x, was },
            Some(was) if on(".handle--w") => Grab { grip: Grip::West, from: x, was },
            Some(was) if on(".handle--e") => Grab { grip: Grip::East, from: x, was },
            _ => {
                let p = x.clamp(x0, x1);
                self.0.sel.set(Some((p, p)));
                Grab { grip: Grip::East, from: x, was: (p, p) }
            }
        };
        self.0.grab.set(Some(grab));
        self.0.g.set("pointer-events", "none");
        self.0.g.must(".overlay").set("cursor", if grab.grip == Grip::Move { "move" } else { "ew-resize" });
        self.draw();
    }
    fn follow(&self, client: f64, both: bool) {
        let Some(g) = self.0.grab.get() else { return };
        let [x0, _, x1, _] = self.0.area.get();
        self.0.sel.set(Some(g.at(self.x(client), (x0, x1), both)));
        self.draw();
    }
    fn finish(&self) {
        self.0.grab.set(None);
        self.0.g.set("pointer-events", "all");
        self.0.g.must(".overlay").set("cursor", "crosshair");
        self.0.sel.set(self.0.sel.get().filter(|s| s.1 > s.0));
        self.draw();
        (self.0.end)(self.0.sel.get())
    }
    fn draw(&self) {
        let [_, y0, _, y1] = self.0.area.get();
        let s = self.0.sel.get();
        let h = HANDLE / 2.0;
        let (a, b) = s.unwrap_or_default();
        for (c, x, y, w, hh) in [(".selection", a, y0, b - a, y1 - y0), (".handle--w", a - h, y0 - h, HANDLE, y1 - y0 + HANDLE), (".handle--e", b - h, y0 - h, HANDLE, y1 - y0 + HANDLE)] {
            let r = self.0.g.must(c);
            r.css("display", if s.is_some() { "" } else { "none" });
            if s.is_some() {
                for (k, v) in [("x", x), ("y", y), ("width", w), ("height", hh)] {
                    r.set(k, &v.to_string());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gestures() {
        let area = (10.0, 100.0);
        let g = |grip, was| Grab { grip, from: 50.0, was };
        assert_eq!(g(Grip::East, (50.0, 50.0)).at(70.0, area, false), (50.0, 70.0));
        assert_eq!(g(Grip::East, (50.0, 50.0)).at(5.0, area, false), (10.0, 50.0)); // to the other side
        assert_eq!(g(Grip::East, (50.0, 50.0)).at(70.0, area, true), (30.0, 70.0));
        assert_eq!(g(Grip::West, (50.0, 80.0)).at(40.0, area, false), (40.0, 80.0));
        assert_eq!(g(Grip::West, (50.0, 80.0)).at(40.0, area, true), (40.0, 90.0));
        assert_eq!(g(Grip::Move, (40.0, 60.0)).at(400.0, area, false), (80.0, 100.0));
        assert_eq!(g(Grip::Move, (40.0, 60.0)).at(0.0, area, false), (10.0, 30.0));
    }
}
