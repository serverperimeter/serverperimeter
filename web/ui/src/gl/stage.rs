//! A WebGL canvas that fills an element: size, orbit controls and the picture loop. Shared by globe and cloud.
use super::orbit::{Orbit, Pointers, capture, wheel_pixels};
use super::webgl::Gl;
use crate::dom::*;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use wasm_bindgen::JsCast;

/// Pixels of the screen per CSS pixel, at most 2.
pub fn ratio() -> f64 {
    window().device_pixel_ratio().clamp(1.0, 2.0)
}
/// Gives the canvas its size on the page and in pixels.
pub fn size_canvas(c: &HtmlCanvasElement, w: f64, h: f64) {
    let k = ratio();
    c.set_width((w * k) as u32);
    c.set_height((h * k) as u32);
    c.css("width", &format!("{w}px"));
    c.css("height", &format!("{h}px"));
}

pub struct Stage {
    el: HtmlElement,
    pub canvas: HtmlCanvasElement,
    pub gl: Gl,
    pub orbit: RefCell<Orbit>,
    pointers: RefCell<Pointers>,
    /// CSS pixels
    pub size: Cell<(f64, f64)>,
    draw: RefCell<Option<Rc<dyn Fn()>>>,
    subs: RefCell<Vec<Listener>>,
    ro: RefCell<Option<web_sys::ResizeObserver>>,
    raf: Cell<i32>,
    alive: Cell<bool>,
}
impl Stage {
    pub fn new(el: &HtmlElement, orbit: Orbit) -> Result<Rc<Stage>, String> {
        let canvas: HtmlCanvasElement = create("canvas", "gl").unchecked_into();
        let gl = Gl::new(&canvas, false)?;
        canvas.css("touch-action", "none");
        el.add(&canvas);
        let s = Rc::new(Stage {
            el: el.clone(),
            canvas,
            gl,
            orbit: RefCell::new(orbit),
            pointers: RefCell::default(),
            size: Cell::new((0.0, 0.0)),
            draw: RefCell::default(),
            subs: RefCell::default(),
            ro: RefCell::default(),
            raf: Cell::new(0),
            alive: Cell::new(true),
        });
        s.resize();
        s.listen();
        Ok(s)
    }
    /// Listens on the canvas until `free`.
    pub fn on(self: &Rc<Self>, ev: &str, f: impl Fn(&Rc<Stage>, &Event) + 'static) {
        self.on_target(&self.canvas.clone().into(), ev, f)
    }
    fn on_target(self: &Rc<Self>, target: &web_sys::EventTarget, ev: &str, f: impl Fn(&Rc<Stage>, &Event) + 'static) {
        let me = Rc::downgrade(self);
        let l = Listener::new(target, ev, false, move |e| {
            if let Some(s) = me.upgrade().filter(|s| s.alive.get()) {
                f(&s, &e)
            }
        });
        self.subs.borrow_mut().push(l);
    }
    fn listen(self: &Rc<Self>) {
        self.on("pointerdown", |s, e| {
            capture(e, &s.canvas);
            s.pointers.borrow_mut().press(e.unchecked_ref(), false);
            s.orbit.borrow_mut().auto = None;
        });
        self.on("pointermove", |s, e| s.pointers.borrow_mut().drag(e.unchecked_ref(), &mut s.orbit.borrow_mut(), s.size.get().1.max(1.0)));
        for ev in ["pointerup", "pointercancel"] {
            self.on(ev, |s, e| s.pointers.borrow_mut().release(e.unchecked_ref::<web_sys::PointerEvent>().pointer_id()));
        }
        self.on("wheel", |s, e| {
            e.prevent_default();
            let mut o = s.orbit.borrow_mut();
            o.auto = None;
            o.wheel(wheel_pixels(e.unchecked_ref()));
        });
        self.on("contextmenu", |_, e| e.prevent_default());
        self.on_target(&document().into(), "visibilitychange", |s, _| s.next());
        let me = Rc::downgrade(self);
        *self.ro.borrow_mut() = Some(on_resize(&self.el, move || {
            if let Some(s) = me.upgrade().filter(|s| s.alive.get()) {
                s.resize()
            }
        }));
    }
    pub fn resize(&self) {
        let (w, h) = (self.el.client_width() as f64, self.el.client_height() as f64);
        if w == 0.0 || h == 0.0 || self.size.replace((w, h)) == (w, h) {
            return;
        }
        size_canvas(&self.canvas, w, h);
        self.gl.c.viewport(0, 0, self.canvas.width() as i32, self.canvas.height() as i32);
        self.orbit.borrow_mut().cam.aspect = w / h;
    }
    /// Draws every frame until `free`; pauses while the page is in the background.
    pub fn run(self: &Rc<Self>, draw: impl Fn() + 'static) {
        *self.draw.borrow_mut() = Some(Rc::new(draw));
        self.next()
    }
    fn next(self: &Rc<Self>) {
        if self.raf.get() == 0 && self.alive.get() && !document().hidden() {
            // the loop holds no strong reference: a dropped view ends by itself
            let me = Rc::downgrade(self);
            self.raf.set(raf(move |_| {
                if let Some(s) = me.upgrade() {
                    s.raf.set(0);
                    s.frame()
                }
            }));
        }
    }
    fn frame(self: &Rc<Self>) {
        if !self.alive.get() || document().hidden() {
            return;
        }
        let held = self.pointers.borrow().held();
        self.orbit.borrow_mut().update(held);
        let draw = self.draw.borrow().clone();
        if let Some(d) = draw {
            d()
        }
        self.next()
    }
    /// Position of a mouse event in the picture, -1 to 1, y up.
    pub fn ndc(&self, e: &MouseEvent) -> (f64, f64) {
        let r = self.canvas.get_bounding_client_rect();
        ((e.client_x() as f64 - r.left()) / r.width() * 2.0 - 1.0, 1.0 - (e.client_y() as f64 - r.top()) / r.height() * 2.0)
    }
    pub fn free(&self) {
        if !self.alive.replace(false) {
            return;
        }
        let id = self.raf.replace(0);
        if id != 0 {
            let _ = window().cancel_animation_frame(id);
        }
        self.subs.borrow_mut().drain(..).for_each(|l| l.off());
        if let Some(ro) = self.ro.borrow_mut().take() {
            ro.disconnect()
        }
        *self.draw.borrow_mut() = None;
        self.gl.free();
        self.canvas.remove();
    }
}
