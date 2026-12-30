//! Cloud of /24 networks: the first three octets are x, y, z; size by requests, colour by the blocked share.
use super::math::*;
use super::orbit::Orbit;
use super::stage::{Stage, ratio};
use super::webgl::*;
use crate::prelude::*;
use crate::viz;
use web_sys::{CanvasRenderingContext2d, WebGl2RenderingContext as C, WebGlProgram, WebGlTexture};

const POINT_VS: &str = "#version 300 es
layout(location=0) in vec3 p; layout(location=1) in vec3 c; layout(location=2) in float s;
uniform mat4 m; uniform float k; out vec3 v;
void main(){ v = c; gl_Position = m * vec4(p, 1.0); gl_PointSize = s * k / gl_Position.w; }";
const POINT_FS: &str = "#version 300 es
precision mediump float; in vec3 v; out vec4 o;
void main(){ float d = length(gl_PointCoord - 0.5); if (d > 0.5) discard; o = vec4(v, (1.0 - smoothstep(0.36, 0.5, d)) * 0.92); }";
/// How near the pointer has to come to a point.
const NEAR: f64 = 0.035;

/// The first three octets of "1.2.3.0/24"
fn octets(net: &str) -> Option<[u8; 3]> {
    let (a, bits) = net.split_once('/').unwrap_or((net, "24"));
    if bits.is_empty() || !bits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let p: Vec<&str> = a.split('.').collect();
    let ok = |s: &&str| (1..=3).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_digit());
    if p.len() != 4 || !p.iter().all(|s| ok(s)) {
        return None;
    }
    Some([p[0].parse().ok()?, p[1].parse().ok()?, p[2].parse().ok()?])
}
fn position(o: [u8; 3]) -> V3 {
    o.map(|v| v as f64 / 255.0 * 2.0 - 1.0)
}
/// Index of the point under the ray, the one nearest to the eye.
fn pick(ray: &Ray, pts: &[V3]) -> Option<usize> {
    let hit = |(i, p): (usize, &V3)| ray.near_point(*p).filter(|(d, _)| *d <= NEAR).map(|(_, t)| (i, t));
    pts.iter().enumerate().filter_map(hit).min_by(|a, b| a.1.total_cmp(&b.1)).map(|x| x.0)
}

struct View {
    stage: Rc<Stage>,
    flat: WebGlProgram,
    tex: WebGlProgram,
    dots: WebGlProgram,
    frame: Mesh,
    ring: Mesh,
    points: Mesh,
    buf: Buf,
    square: Mesh,
    labels: Vec<(WebGlTexture, V3)>,
}
type Hover = Box<dyn Fn(Option<&Value>, Option<&MouseEvent>)>;
struct Inner {
    el: HtmlElement,
    pick: Box<dyn Fn(&Value)>,
    hover: Hover,
    view: RefCell<Option<Rc<View>>>,
    items: RefCell<Rc<Vec<Value>>>,
    pts: RefCell<Vec<V3>>,
    sel: Cell<Option<usize>>,
    down: Cell<Option<(i32, i32)>>,
}
/// charts/cloud.js. `stop` (or dropping the last clone) gives the graphics memory back; `start` builds it again.
#[derive(Clone)]
pub struct Cloud(Rc<Inner>);

impl Cloud {
    /// Builds and starts. `Err` without WebGL2; the message is then already shown in `el`.
    pub fn new(el: &HtmlElement, pick: impl Fn(&Value) + 'static, hover: impl Fn(Option<&Value>, Option<&MouseEvent>) + 'static) -> Result<Cloud, String> {
        let c = Cloud(Rc::new(Inner {
            el: el.clone(),
            pick: Box::new(pick),
            hover: Box::new(hover),
            view: RefCell::default(),
            items: RefCell::default(),
            pts: RefCell::default(),
            sel: Cell::new(None),
            down: Cell::new(None),
        }));
        c.0.build()?;
        Ok(c)
    }
    /// [{net, n, blocked, cc, asn}]
    pub fn set(&self, points: &Value) {
        let i = &self.0;
        let (mut items, mut pts) = (vec![], vec![]);
        for x in points.arr() {
            let Some(o) = octets(&x.g("net").text()) else { continue };
            let mut it = x.clone();
            it["n"] = json!(x.g("n").f());
            it["blocked"] = json!(x.g("blocked").f());
            items.push(it);
            pts.push(position(o));
        }
        *i.items.borrow_mut() = Rc::new(items);
        *i.pts.borrow_mut() = pts;
        i.sel.set(None);
        i.fill();
    }
    /// Runs already after `new`; needed only after `stop`.
    pub fn start(&self) {
        if self.0.view.borrow().is_none() {
            let _ = self.0.build();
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

/// Text on a transparent picture of 256 × 64.
fn label(gl: &Gl, text: &str, color: &str) -> Result<WebGlTexture, String> {
    let c: HtmlCanvasElement = create("canvas", "").unchecked_into();
    c.set_width(256);
    c.set_height(64);
    if let Ok(Some(x)) = c.get_context("2d") {
        let x: CanvasRenderingContext2d = x.unchecked_into();
        x.set_font(&format!("26px {}", font()));
        x.set_fill_style_str(color);
        x.set_text_baseline("middle");
        let _ = x.fill_text(text, 6.0, 32.0);
    }
    let t = gl.texture()?;
    gl.upload(&t, &c);
    Ok(t)
}
/// Font of the page.
pub fn font() -> String {
    window().get_computed_style(&body()).ok().flatten().and_then(|s| s.get_property_value("font-family").ok()).filter(|s| !s.is_empty()).unwrap_or_else(|| "sans-serif".into())
}

impl Inner {
    fn drop_view(&self) {
        let v = self.view.borrow_mut().take();
        if let Some(v) = v {
            v.stage.free()
        }
    }
    fn view(&self) -> Option<Rc<View>> {
        self.view.borrow().clone()
    }
    fn build(self: &Rc<Self>) -> Result<(), String> {
        let v = self.make_view().map_err(|_| {
            let m = t("dash.chart.no_webgl_cloud");
            self.el.html(&format!("<div class=\"empty\">{m}</div>"));
            m
        })?;
        let stage = v.stage.clone();
        *self.view.borrow_mut() = Some(Rc::new(v));
        self.fill();
        self.listen(&stage);
        let me = Rc::downgrade(self);
        stage.run(move || {
            if let Some(i) = me.upgrade() {
                i.draw()
            }
        });
        Ok(())
    }
    fn listen(self: &Rc<Self>, stage: &Rc<Stage>) {
        let on = |ev: &str, f: fn(&Rc<Inner>, &Stage, &MouseEvent)| {
            let me = Rc::downgrade(self);
            stage.on(ev, move |s, e| {
                if let Some(i) = me.upgrade() {
                    f(&i, s, e.mouse())
                }
            });
        };
        on("pointerdown", |i, _, e| i.down.set(Some((e.client_x(), e.client_y()))));
        on("click", |i, s, e| {
            if i.down.get().is_some_and(|(x, y)| ((e.client_x() - x) as f64).hypot((e.client_y() - y) as f64) > 4.0) {
                return;
            }
            let Some(k) = i.hit(s, e) else { return };
            i.sel.set(Some(k));
            let items = i.items.borrow().clone();
            (i.pick)(&items[k])
        });
        on("mousemove", |i, s, e| {
            let items = i.items.borrow().clone();
            (i.hover)(i.hit(s, e).map(|k| &items[k]), Some(e))
        });
        on("mouseleave", |i, _, _| (i.hover)(None, None));
        stage.on("webglcontextlost", |_, e| e.prevent_default());
        let me = Rc::downgrade(self);
        stage.on("webglcontextrestored", move |_, _| {
            let me = me.clone();
            after(0, move || {
                if let Some(i) = me.upgrade().filter(|i| i.view.borrow().is_some()) {
                    i.drop_view();
                    let _ = i.build();
                }
            })
        });
    }
    fn hit(&self, s: &Stage, e: &MouseEvent) -> Option<usize> {
        let (x, y) = s.ndc(e);
        pick(&s.orbit.borrow().cam.ray(x, y), &self.pts.borrow())
    }
    fn make_view(&self) -> Result<View, String> {
        let cam = Camera { pos: [2.6, 1.8, 3.1], target: [0.0; 3], fov: 40.0, aspect: 1.0, near: 0.05, far: 50.0 };
        let mut orbit = Orbit::new(cam, 1.2, 8.0);
        orbit.damping = true;
        orbit.auto = (!reduced_motion()).then_some(0.4);
        let stage = Stage::new(&self.el, orbit)?;
        let r = Self::meshes(&stage);
        if r.is_err() {
            stage.free()
        }
        r
    }
    fn meshes(stage: &Rc<Stage>) -> Result<View, String> {
        let gl = &stage.gl;
        // the 12 edges of the cube: corners that differ in one coordinate
        let corner = |c: usize| [0, 1, 2].map(|k| if c >> k & 1 == 1 { 1f32 } else { -1.0 });
        let edges: Vec<f32> = (0..8).flat_map(|a| (0..3).filter(move |k| a >> k & 1 == 0).flat_map(move |k| [corner(a), corner(a | 1 << k)])).flatten().collect();
        let frame = gl.filled(&edges)?;
        let ring_pts = ring(0.035, 0.045, 32);
        let ring_buf = gl.filled(&ring_pts)?;
        let square = gl.filled(&[-0.25, 0.0625, 0.0, 0.0, 0.0, -0.25, -0.0625, 0.0, 0.0, 1.0, 0.25, 0.0625, 0.0, 1.0, 0.0, 0.25, -0.0625, 0.0, 1.0, 1.0])?;
        let buf = gl.buffer()?;
        let part = |at, size, off| Attr { stride: 7, off, ..Attr::new(at, size, &buf) };
        let mut labels = vec![];
        for (i, at) in [[0.15, -1.12, 1.12], [-1.3, 0.05, 1.12], [1.32, -1.12, 0.1]].into_iter().enumerate() {
            labels.push((label(gl, &tf("dash.chart.octet", &[("i", &(i + 1))]), &viz::color("mut"))?, at));
        }
        Ok(View {
            flat: gl.program(FLAT_VS, FLAT_FS)?,
            tex: gl.program(TEX_VS, TEX_FS)?,
            dots: gl.program(POINT_VS, POINT_FS)?,
            frame: gl.mesh(C::LINES, &[Attr::new(0, 3, &frame)], None, edges.len() / 3)?,
            ring: gl.mesh(C::TRIANGLE_STRIP, &[Attr::new(0, 3, &ring_buf)], None, ring_pts.len() / 3)?,
            points: gl.mesh(C::POINTS, &[part(0, 3, 0), part(1, 3, 3), part(2, 1, 6)], None, 0)?,
            square: gl.mesh(C::TRIANGLE_STRIP, &[Attr { stride: 5, ..Attr::new(0, 3, &square) }, Attr { stride: 5, off: 3, ..Attr::new(1, 2, &square) }], None, 4)?,
            buf: buf.clone(),
            labels,
            stage: stage.clone(),
        })
    }
    fn fill(&self) {
        let Some(v) = self.view() else { return };
        let (items, pts) = (self.items.borrow(), self.pts.borrow());
        let max = (items.iter().map(|i| i.g("n").f()).fold(2.0, f64::max) + 1.0).ln();
        let (ok, bad) = (viz::color("acc"), viz::color("deny"));
        let mut d = Vec::with_capacity(pts.len() * 7);
        for (it, p) in items.iter().zip(pts.iter()) {
            let (n, blocked) = (it.g("n").f(), it.g("blocked").f());
            let r = if n != 0.0 { blocked / n } else { 0.0 };
            let c = if r > 0.0 { rgba(&viz::mix(&ok, &bad, (0.35 + 0.65 * r).min(1.0)), 1.0) } else { rgba(&ok, 1.0) };
            d.extend([p[0] as f32, p[1] as f32, p[2] as f32, c[0], c[1], c[2], (0.03 + 0.1 * ((n + 1.0).ln() / max)) as f32]);
        }
        v.stage.gl.fill(&v.buf, &d);
    }
    fn draw(&self) {
        let Some(v) = self.view() else { return };
        let gl = &v.stage.gl;
        let cam = v.stage.orbit.borrow().cam;
        let m = cam.matrix();
        gl.clear();
        gl.c.use_program(Some(&v.flat));
        gl.set_m(&v.flat, "m", &m);
        gl.set_c(&v.flat, "c", rgba(&viz::color("line2"), 1.0));
        gl.draw(&v.frame);

        gl.c.depth_mask(false);
        let pts = self.pts.borrow();
        if !pts.is_empty() {
            gl.c.use_program(Some(&v.dots));
            gl.set_m(&v.dots, "m", &m);
            gl.set_f(&v.dots, "k", v.stage.size.get().1 * ratio() * 0.9);
            gl.draw_part(&v.points, 0, pts.len() as i32);
        }
        // the texts always face the viewer
        let (right, up, fwd) = cam.axes();
        gl.c.use_program(Some(&v.tex));
        for (t, at) in &v.labels {
            gl.c.bind_texture(C::TEXTURE_2D, Some(t));
            gl.set_m(&v.tex, "m", &m.mul(&Mat4::basis(right, up, scale(fwd, -1.0), *at)));
            gl.draw(&v.square);
        }
        if let Some(p) = self.sel.get().and_then(|i| pts.get(i)) {
            gl.c.disable(C::DEPTH_TEST);
            gl.c.use_program(Some(&v.flat));
            gl.set_m(&v.flat, "m", &m.mul(&Mat4::facing(*p, sub(cam.pos, *p))));
            gl.set_c(&v.flat, "c", rgba(&viz::color("fg"), 0.9));
            gl.draw(&v.ring);
            gl.c.enable(C::DEPTH_TEST);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn networks() {
        assert_eq!(octets("1.2.3.0/24"), Some([1, 2, 3]));
        assert_eq!(octets("255.0.10.7"), Some([255, 0, 10]));
        for bad in ["", "1.2.3", "256.1.1.0/24", "1.2.3.0/", "a.b.c.d", "2a03::/32", "1.2.3.4444"] {
            assert_eq!(octets(bad), None, "{bad}");
        }
        assert_eq!(position([0, 255, 0]), [-1.0, 1.0, -1.0]);
    }
    #[test]
    fn the_nearest_point_on_the_ray_wins() {
        let r = Ray { from: [0.0, 0.0, 5.0], dir: [0.0, 0.0, -1.0] };
        let pts = [[0.0, 0.0, -1.0], [0.03, 0.0, 1.0], [0.04, 0.0, 2.0], [0.0, 0.0, 6.0]];
        assert_eq!(pick(&r, &pts), Some(1));
        assert_eq!(pick(&r, &pts[2..]), None);
    }
}
