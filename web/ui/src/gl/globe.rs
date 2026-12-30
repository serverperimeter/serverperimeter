//! Globe: countries by traffic or rule, and an arc for every live request flying to the server.
use super::atlas;
use super::math::*;
use super::orbit::Orbit;
use super::stage::Stage;
use super::webgl::*;
use crate::prelude::*;
use crate::viz;
use std::collections::HashMap;
use web_sys::{CanvasRenderingContext2d, Path2d, WebGl2RenderingContext as C, WebGlProgram, WebGlTexture};

/// Arcs at the same time, points per arc.
const POOL: usize = 90;
const SEG: usize = 48;
const PTS: usize = SEG + 1;

/// Point above a place on the globe; the same mapping as the texture of `sphere`.
fn place(lon: f64, lat: f64, r: f64) -> V3 {
    let (phi, th) = ((lon + 180.0).to_radians(), (90.0 - lat).to_radians());
    [-r * phi.cos() * th.sin(), r * th.cos(), r * phi.sin() * th.sin()]
}
/// Angle between two places and the arc between them; `None` when they are the same place.
fn arc(a: V3, b: V3) -> Option<(f64, Vec<f32>)> {
    let ang = dot(a, b).clamp(-1.0, 1.0).acos();
    if ang < 0.01 {
        return None;
    }
    let alt = 0.06 + 0.32 * ang / std::f64::consts::PI;
    let s = ang.sin().max(1e-6);
    let pts = (0..PTS).flat_map(|i| {
        let t = i as f64 / SEG as f64;
        let p = add(scale(a, ((1.0 - t) * ang).sin() / s), scale(b, (t * ang).sin() / s));
        scale(norm(p), 1.003 + alt * (std::f64::consts::PI * t).sin()).map(|v| v as f32)
    });
    Some((ang, pts.collect()))
}
/// (first point, points) to draw at `p` = age / duration; `None` when it is over.
fn visible(p: f64) -> Option<(i32, i32)> {
    if p >= 1.4 {
        return None;
    }
    let head = ((p * SEG as f64).floor() as i32).min(SEG as i32);
    let tail = (((p - 0.4) * SEG as f64).floor() as i32).max(0);
    Some((tail.min(SEG as i32), (head - tail + 1).max(0)))
}

#[derive(Clone, Default)]
struct Slot {
    born: f64,
    dur: f64,
    kind: &'static str,
}
struct Shapes {
    lands: Vec<(Option<&'static str>, Path2d)>,
    borders: Path2d,
}
/// What lives on the graphics card.
struct View {
    stage: Rc<Stage>,
    flat: WebGlProgram,
    tex_prog: WebGlProgram,
    ball: Mesh,
    dot: Mesh,
    ring: Mesh,
    arcs: Mesh,
    arc_buf: Buf,
    tex: WebGlTexture,
    paper: HtmlCanvasElement,
}
struct Inner {
    el: HtmlElement,
    view: RefCell<Option<Rc<View>>>,
    shapes: RefCell<Option<Rc<Shapes>>>,
    counts: RefCell<HashMap<String, f64>>,
    max: Cell<f64>,
    rules: RefCell<HashMap<String, String>>,
    target: Cell<(f64, f64)>,
    slots: RefCell<Vec<Option<Slot>>>,
    next: Cell<usize>,
    last: RefCell<HashMap<(String, &'static str), f64>>,
}

/// charts/globe.js. `stop` (or dropping the last clone) gives the graphics memory back; `start` builds it again.
#[derive(Clone)]
pub struct Globe(Rc<Inner>);

impl Globe {
    /// Builds and starts. `Err` without WebGL2; the message is then already shown in `el`.
    pub fn new(el: &HtmlElement) -> Result<Globe, String> {
        let g = Globe(Rc::new(Inner {
            el: el.clone(),
            view: RefCell::default(),
            shapes: RefCell::default(),
            counts: RefCell::default(),
            max: Cell::new(1.0),
            rules: RefCell::default(),
            target: Cell::new((2.35, 48.86)),
            slots: RefCell::new(vec![None; POOL]),
            next: Cell::new(0),
            last: RefCell::default(),
        }));
        g.0.build()?;
        g.load();
        Ok(g)
    }
    fn load(&self) {
        let me = Rc::downgrade(&self.0);
        spawn(async move {
            let land = viz::land().await;
            let Some(i) = me.upgrade() else { return };
            let Some(land) = land else {
                if i.view.borrow().is_some() {
                    i.drop_view();
                    let e = tf("dash.chart.map_failed", &[("s", &"—")]);
                    i.el.html(&format!("<div class=\"empty err\">{}</div>", tf("dash.geo.globe_failed", &[("e", &esc(e))])));
                }
                return;
            };
            let path = |d: String| Path2d::new_with_path_string(&d).ok();
            let Some(borders) = path(atlas::borders(&land)) else { return };
            let lands = land.iter().filter_map(|l| Some((atlas::code(&l.id, &l.name), path(atlas::shape(&l.polys))?))).collect();
            *i.shapes.borrow_mut() = Some(Rc::new(Shapes { lands, borders }));
            i.paint();
        });
    }
    /// {countries: [{cc, n}], target: {lat, lon}}
    pub fn set(&self, geo: &Value) {
        let i = &self.0;
        let counts: HashMap<String, f64> = geo.g("countries").arr().iter().map(|c| (c.g("cc").text(), c.g("n").f())).collect();
        i.max.set(counts.values().copied().fold(1.0, f64::max));
        *i.counts.borrow_mut() = counts;
        if let Some(lat) = geo.g("target").g("lat").n() {
            i.target.set((geo.g("target").g("lon").f(), lat));
        }
        i.paint();
    }
    /// Countries under a rule: {"TR": "deny", "DE": "challenge"}
    pub fn set_rules(&self, rules: &Value) {
        *self.0.rules.borrow_mut() = rules.entries().into_iter().map(|(k, v)| (k.to_string(), v.text())).collect();
        self.0.paint();
    }
    /// A live request flies from its country to the server.
    pub fn arc(&self, ev: &Value) {
        self.0.fly(ev)
    }
    /// Runs already after `new`; needed only after `stop`.
    pub fn start(&self) {
        if self.0.view().is_some() || self.0.build().is_err() {
            return;
        }
        if self.0.shapes.borrow().is_none() {
            self.load()
        }
    }
    pub fn stop(&self) {
        self.0.drop_view()
    }
    pub fn resize(&self) {
        if let Some(v) = self.0.view.borrow().as_ref() {
            v.stage.resize()
        }
    }
}
impl Drop for Inner {
    fn drop(&mut self) {
        self.drop_view()
    }
}

impl Inner {
    fn drop_view(&self) {
        let v = self.view.borrow_mut().take();
        if let Some(v) = v {
            v.stage.free()
        }
        self.slots.borrow_mut().fill(None);
    }
    fn build(self: &Rc<Self>) -> Result<(), String> {
        let v = self.make_view().map_err(|_| {
            let m = t("dash.chart.no_webgl_globe");
            self.el.html(&format!("<div class=\"empty\">{m}</div>"));
            m
        })?;
        let me = Rc::downgrade(self);
        let stage = v.stage.clone();
        *self.view.borrow_mut() = Some(Rc::new(v));
        self.paint();
        stage.on("webglcontextlost", |_, e| e.prevent_default());
        let m = me.clone();
        stage.on("webglcontextrestored", move |_, _| {
            let m = m.clone();
            after(0, move || {
                if let Some(i) = m.upgrade().filter(|i| i.view.borrow().is_some()) {
                    i.drop_view();
                    let _ = i.build();
                }
            })
        });
        stage.run(move || {
            if let Some(i) = me.upgrade() {
                i.draw()
            }
        });
        Ok(())
    }
    fn make_view(&self) -> Result<View, String> {
        let cam = Camera { pos: [0.9, 1.1, 3.4], target: [0.0; 3], fov: 32.0, aspect: 1.0, near: 0.1, far: 100.0 };
        let mut orbit = Orbit::new(cam, 1.7, 6.0);
        orbit.damping = true;
        orbit.auto = (!reduced_motion()).then_some(0.35);
        let stage = Stage::new(&self.el, orbit)?;
        let r = self.meshes(&stage);
        if r.is_err() {
            stage.free()
        }
        r
    }
    fn meshes(&self, stage: &Rc<Stage>) -> Result<View, String> {
        let gl = &stage.gl;
        let ball = |a, d| {
            let (pos, uv, ix) = sphere(a, d);
            let (pos, uv) = (gl.filled(&pos)?, gl.filled(&uv)?);
            gl.mesh(C::TRIANGLES, &[Attr::new(0, 3, &pos), Attr::new(1, 2, &uv)], Some(&ix), ix.len())
        };
        let ring_pts = ring(0.03, 0.036, 32);
        let ring_buf = gl.filled(&ring_pts)?;
        let arc_buf = gl.filled(&vec![0.0; POOL * PTS * 3])?;
        let paper: HtmlCanvasElement = create("canvas", "").unchecked_into();
        paper.set_width(atlas::W as u32);
        paper.set_height(atlas::H as u32);
        Ok(View {
            flat: gl.program(FLAT_VS, FLAT_FS)?,
            tex_prog: gl.program(TEX_VS, TEX_FS)?,
            ball: ball(96, 64)?,
            dot: ball(12, 8)?,
            ring: gl.mesh(C::TRIANGLE_STRIP, &[Attr::new(0, 3, &ring_buf)], None, ring_pts.len() / 3)?,
            arcs: gl.mesh(C::LINE_STRIP, &[Attr::new(0, 3, &arc_buf)], None, POOL * PTS)?,
            arc_buf,
            tex: gl.texture()?,
            paper,
            stage: stage.clone(),
        })
    }
    fn view(&self) -> Option<Rc<View>> {
        self.view.borrow().clone()
    }
    /// Draws the countries on the texture.
    fn paint(&self) {
        let Some(v) = self.view() else { return };
        let Some(x) = v.paper.get_context("2d").ok().flatten() else { return };
        let x: CanvasRenderingContext2d = x.unchecked_into();
        x.set_fill_style_str(&viz::color("sea"));
        x.fill_rect(0.0, 0.0, atlas::W, atlas::H);
        x.set_stroke_style_str(&viz::color("line"));
        x.set_line_width(1.0);
        if let Ok(p) = Path2d::new_with_path_string(&atlas::graticule()) {
            x.stroke_with_path(&p);
        }
        if let Some(s) = self.shapes.borrow().as_ref() {
            let (counts, rules) = (self.counts.borrow(), self.rules.borrow());
            let (land, deny, chal) = (viz::color("land"), viz::color("deny"), viz::color("chal"));
            for (cc, p) in &s.lands {
                // a rule colours the country whatever its traffic
                let rule = cc.and_then(|c| rules.get(c)).map(String::as_str);
                let n = cc.and_then(|c| counts.get(c)).copied().unwrap_or(0.0);
                match rule {
                    Some("deny") => x.set_fill_style_str(&deny),
                    Some("challenge") => x.set_fill_style_str(&chal),
                    _ if n > 0.0 => x.set_fill_style_str(&viz::traffic_color(self.max.get(), n)),
                    _ => x.set_fill_style_str(&land),
                }
                x.fill_with_path_2d(p);
            }
            x.set_stroke_style_str(&viz::color("bg"));
            x.set_line_width(1.2);
            x.stroke_with_path(&s.borders);
        }
        v.stage.gl.upload(&v.tex, &v.paper);
    }
    fn fly(&self, ev: &Value) {
        let Some(v) = self.view() else { return };
        let cc = ev.g("cc").s();
        let Some((lat, lon)) = crate::shell::country_center(cc) else { return };
        let kind = viz::flow_kind(ev);
        let now = now_ms();
        let mut last = self.last.borrow_mut();
        let at = last.entry((cc.to_string(), kind)).or_insert(0.0);
        if now - *at < if kind == "ok" { 220.0 } else { 90.0 } {
            return;
        }
        *at = now;
        let (tlon, tlat) = self.target.get();
        let Some((ang, pts)) = arc(place(lon, lat, 1.0), place(tlon, tlat, 1.0)) else { return };
        let mut slots = self.slots.borrow_mut();
        let i = slots.iter().position(Option::is_none).unwrap_or_else(|| self.next.replace((self.next.get() + 1) % POOL));
        v.stage.gl.fill_part(&v.arc_buf, i * PTS * 3, &pts);
        slots[i] = Some(Slot { born: now, dur: 1100.0 + 900.0 * ang / std::f64::consts::PI, kind });
    }
    fn draw(&self) {
        let Some(v) = self.view() else { return };
        let gl = &v.stage.gl;
        let m = v.stage.orbit.borrow().cam.matrix();
        gl.clear();
        gl.c.use_program(Some(&v.tex_prog));
        gl.set_m(&v.tex_prog, "m", &m);
        gl.c.bind_texture(C::TEXTURE_2D, Some(&v.tex));
        gl.draw(&v.ball);

        let (lon, lat) = self.target.get();
        let p = place(lon, lat, 1.002);
        gl.c.use_program(Some(&v.flat));
        let fg = viz::color("fg");
        gl.set_m(&v.flat, "m", &m.mul(&Mat4::basis([0.018, 0.0, 0.0], [0.0, 0.018, 0.0], [0.0, 0.0, 0.018], p)));
        gl.set_c(&v.flat, "c", rgba(&fg, 1.0));
        gl.draw(&v.dot);
        gl.set_m(&v.flat, "m", &m.mul(&Mat4::facing(p, p)));
        gl.set_c(&v.flat, "c", rgba(&fg, 0.6));
        gl.draw(&v.ring);

        let mut slots = self.slots.borrow_mut();
        if slots.iter().all(Option::is_none) {
            return;
        }
        gl.set_m(&v.flat, "m", &m);
        gl.c.depth_mask(false);
        let (now, still) = (now_ms(), reduced_motion());
        let look = [("ok", viz::color("acc"), 0.55), ("deny", viz::color("deny"), 0.95), ("chal", viz::color("chal"), 0.95)];
        for (kind, css, a) in look {
            gl.set_c(&v.flat, "c", rgba(&css, a));
            for (i, s) in slots.iter_mut().enumerate() {
                let Some(x) = s.as_ref().filter(|x| x.kind == kind) else { continue };
                match visible((now - x.born) / x.dur) {
                    None => *s = None,
                    Some((from, n)) => {
                        let (from, n) = if still { (0, PTS as i32) } else { (from, n) };
                        gl.draw_part(&v.arcs, (i * PTS) as i32 + from, n);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn places_match_the_texture() {
        let (pos, uv, _) = sphere(36, 18);
        for (i, u) in uv.chunks(2).enumerate() {
            let p = place(u[0] as f64 * 360.0 - 180.0, 90.0 - u[1] as f64 * 180.0, 1.0);
            for k in 0..3 {
                assert!((p[k] - pos[i * 3 + k] as f64).abs() < 1e-5);
            }
        }
    }
    #[test]
    fn arcs_start_and_end_on_the_ground_and_stay_above() {
        let (ang, p) = arc(place(35.0, 39.0, 1.0), place(2.35, 48.86, 1.0)).unwrap();
        assert!(ang > 0.3 && p.len() == PTS * 3);
        let r = |i: usize| (0..3).map(|k| p[i * 3 + k].powi(2)).sum::<f32>().sqrt();
        assert!((r(0) - 1.003).abs() < 1e-5 && (r(SEG) - 1.003).abs() < 1e-5 && r(SEG / 2) > 1.06);
        assert!(arc(place(2.0, 48.0, 1.0), place(2.0, 48.0, 1.0)).is_none());
        assert!(arc(place(0.0, 0.0, 1.0), place(180.0, 0.0, 1.0)).unwrap().1.iter().all(|v| v.is_finite()));
    }
    #[test]
    fn the_tail_follows_the_head() {
        assert_eq!(visible(0.0), Some((0, 1)));
        assert_eq!(visible(0.5), Some((4, 21)));
        assert_eq!(visible(1.2), Some((38, 11)));
        assert_eq!(visible(1.4), None);
        for i in 0..140 {
            let (a, n) = visible(i as f64 / 100.0).unwrap();
            assert!(a + n <= PTS as i32);
        }
    }
}
