//! Orbit controls: turn, zoom and shift a camera around its target, with damping and slow turning on its own.
//! `Orbit` is the pure state; `Pointers` translates pointer and wheel events into calls on it.
use super::math::*;
use crate::dom::*;
use std::f64::consts::{PI, TAU};
use wasm_bindgen::JsCast;

const DAMPING: f64 = 0.05;

#[derive(Clone, Copy, Debug)]
pub struct Orbit {
    pub cam: Camera,
    pub min: f64,
    pub max: f64,
    pub damping: bool,
    pub pan: bool,
    /// Speed of the slow turn, `None` = off. The first touch ends it.
    pub auto: Option<f64>,
    turn: (f64, f64),
    zoom: f64,
    shift: V3,
}
impl Orbit {
    pub fn new(cam: Camera, min: f64, max: f64) -> Orbit {
        Orbit { cam, min, max, damping: false, pan: false, auto: None, turn: (0.0, 0.0), zoom: 1.0, shift: [0.0; 3] }
    }
    /// A drag of dx, dy pixels in a picture `h` pixels high.
    pub fn rotate(&mut self, dx: f64, dy: f64, h: f64) {
        self.turn.0 -= TAU * dx / h;
        self.turn.1 -= TAU * dy / h;
    }
    pub fn pan(&mut self, dx: f64, dy: f64, h: f64) {
        if !self.pan {
            return;
        }
        let d = len(sub(self.cam.pos, self.cam.target)) * (self.cam.fov.to_radians() / 2.0).tan();
        let (r, u, _) = self.cam.axes();
        self.shift = add(self.shift, add(scale(r, -2.0 * dx * d / h), scale(u, 2.0 * dy * d / h)));
    }
    /// Wheel movement in pixels; down moves away.
    pub fn wheel(&mut self, delta: f64) {
        self.zoom *= 0.95f64.powf(-delta * 0.01);
    }
    /// Distance is divided by `k` (two fingers).
    pub fn pinch(&mut self, k: f64) {
        self.zoom /= k;
    }
    /// One frame. `held`: a button or finger is down. True when the camera moved.
    pub fn update(&mut self, held: bool) -> bool {
        if let Some(s) = self.auto.filter(|_| !held) {
            self.turn.0 -= TAU / 3600.0 * s;
        }
        let k = if self.damping { DAMPING } else { 1.0 };
        let off = sub(self.cam.pos, self.cam.target);
        let r0 = len(off);
        let theta = off[0].atan2(off[2]) + self.turn.0 * k;
        let phi = (off[1] / r0.max(1e-12)).clamp(-1.0, 1.0).acos() + self.turn.1 * k;
        let phi = phi.clamp(1e-6, PI - 1e-6);
        let r = (r0 * self.zoom).clamp(self.min, self.max);
        let moved = self.turn.0.abs() + self.turn.1.abs() > 1e-7 || len(self.shift) > 1e-9 || r != r0;
        if moved {
            self.cam.target = add(self.cam.target, scale(self.shift, k));
            self.cam.pos = add(self.cam.target, [r * phi.sin() * theta.sin(), r * phi.cos(), r * phi.sin() * theta.cos()]);
        }
        let rest = if self.damping { 1.0 - DAMPING } else { 0.0 };
        self.turn = (self.turn.0 * rest, self.turn.1 * rest);
        self.shift = scale(self.shift, rest);
        self.zoom = 1.0;
        moved
    }
}

/// Pixels a wheel event stands for, whatever unit the browser reports.
pub fn wheel_pixels(e: &web_sys::WheelEvent) -> f64 {
    let k = match e.delta_mode() {
        1 => 16.0,
        2 => 100.0,
        _ => 1.0,
    };
    e.delta_y() * k * if e.ctrl_key() { 10.0 } else { 1.0 }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Turn,
    Pan,
    Dolly,
}
/// Fingers and buttons that are down on a canvas.
#[derive(Default)]
pub struct Pointers {
    /// (pointer id, x, y)
    down: Vec<(i32, f64, f64)>,
    mode: Option<Mode>,
}
impl Pointers {
    pub fn held(&self) -> bool {
        !self.down.is_empty()
    }
    pub fn press(&mut self, e: &web_sys::PointerEvent, pan: bool) {
        let mods = e.ctrl_key() || e.meta_key() || e.shift_key();
        if e.pointer_type() == "touch" {
            self.mode = Some(Mode::Turn);
        } else {
            self.down.clear();
            self.mode = match e.button() {
                0 if !mods => Some(Mode::Turn),
                0 | 2 if pan => Some(Mode::Pan),
                1 => Some(Mode::Dolly),
                _ => None,
            };
        }
        self.down.push((e.pointer_id(), e.client_x() as f64, e.client_y() as f64));
    }
    /// Moves the camera; `h`: height of the picture in pixels.
    pub fn drag(&mut self, e: &web_sys::PointerEvent, orbit: &mut Orbit, h: f64) {
        let Some(i) = self.down.iter().position(|p| p.0 == e.pointer_id()) else { return };
        let before = self.span();
        let (dx, dy) = (e.client_x() as f64 - self.down[i].1, e.client_y() as f64 - self.down[i].2);
        self.down[i] = (e.pointer_id(), e.client_x() as f64, e.client_y() as f64);
        if self.down.len() > 1 {
            if i < 2 {
                orbit.pinch(self.span() / before.max(1.0));
                orbit.pan(dx / 2.0, dy / 2.0, h);
            }
            return;
        }
        match self.mode {
            Some(Mode::Turn) => orbit.rotate(dx, dy, h),
            Some(Mode::Pan) => orbit.pan(dx, dy, h),
            Some(Mode::Dolly) => orbit.wheel(dy),
            None => {}
        }
    }
    fn span(&self) -> f64 {
        match &self.down[..] {
            [a, b, ..] => (a.1 - b.1).hypot(a.2 - b.2).max(1.0),
            _ => 1.0,
        }
    }
    pub fn release(&mut self, id: i32) {
        self.down.retain(|p| p.0 != id);
    }
}
/// Keeps the pointer on the canvas while it is down.
pub fn capture(e: &Event, canvas: &HtmlElement) {
    if let Some(p) = e.dyn_ref::<web_sys::PointerEvent>() {
        let _ = canvas.set_pointer_capture(p.pointer_id());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn orbit() -> Orbit {
        Orbit::new(Camera { pos: [0.0, 0.0, 4.0], target: [0.0; 3], fov: 60.0, aspect: 1.0, near: 0.1, far: 100.0 }, 1.0, 10.0)
    }
    fn dist(o: &Orbit) -> f64 {
        len(sub(o.cam.pos, o.cam.target))
    }
    #[test]
    fn a_quarter_drag_turns_a_quarter() {
        let mut o = orbit();
        o.rotate(100.0, 0.0, 400.0);
        assert!(o.update(true));
        assert!(len(sub(o.cam.pos, [-4.0, 0.0, 0.0])) < 1e-9);
        assert!(!o.update(true));
    }
    #[test]
    fn never_over_the_pole() {
        let mut o = orbit();
        o.rotate(0.0, 5000.0, 400.0);
        o.update(true);
        assert!(o.cam.pos[1] > 3.999 && (dist(&o) - 4.0).abs() < 1e-9);
        assert!(o.cam.axes().0.iter().all(|v| v.is_finite()));
    }
    #[test]
    fn damping_ends_at_the_same_angle() {
        let mut o = orbit();
        o.damping = true;
        o.rotate(100.0, 0.0, 400.0);
        o.update(true);
        assert!(o.cam.pos[0] > -1.0);
        while o.update(true) {}
        assert!(len(sub(o.cam.pos, [-4.0, 0.0, 0.0])) < 1e-4);
    }
    #[test]
    fn zoom_stays_in_range() {
        let mut o = orbit();
        o.wheel(100.0);
        o.update(false);
        assert!((dist(&o) - 4.0 / 0.95).abs() < 1e-9);
        o.wheel(1e5);
        o.update(false);
        assert_eq!(dist(&o), 10.0);
        o.pinch(1e5);
        o.update(false);
        assert_eq!(dist(&o), 1.0);
    }
    #[test]
    fn panning_moves_the_target_under_the_pointer() {
        let mut o = orbit();
        o.pan(50.0, 0.0, 400.0);
        assert!(!o.update(true));
        o.pan = true;
        o.pan(50.0, 0.0, 400.0);
        o.update(true);
        let (x, _) = o.cam.screen([0.0; 3], 400.0, 400.0);
        assert!((x - 250.0).abs() < 1e-6 && (dist(&o) - 4.0).abs() < 1e-9);
    }
    #[test]
    fn turns_on_its_own_only_while_free() {
        let mut o = orbit();
        o.auto = Some(0.4);
        assert!(!o.update(true));
        assert!(o.update(false));
    }
}
