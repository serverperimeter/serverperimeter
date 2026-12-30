//! Small layer over WebGL2: programs, meshes, text sprites. `free` gives everything back, the context included.
//! Colours stay in sRGB from CSS to the screen; blending is the usual "over" on a premultiplied canvas.
use super::math::Mat4;
use crate::dom::*;
use std::cell::RefCell;
use wasm_bindgen::JsCast;
use web_sys::{WebGl2RenderingContext as C, WebGlBuffer, WebGlProgram, WebGlTexture, WebGlVertexArrayObject};

/// One colour for the whole mesh.
pub const FLAT_VS: &str = "#version 300 es
layout(location=0) in vec3 p; uniform mat4 m; void main(){ gl_Position = m * vec4(p, 1.0); }";
pub const FLAT_FS: &str = "#version 300 es
precision mediump float; uniform vec4 c; out vec4 o; void main(){ o = c; }";
pub const TEX_VS: &str = "#version 300 es
layout(location=0) in vec3 p; layout(location=1) in vec2 uv; uniform mat4 m; out vec2 v; void main(){ v = uv; gl_Position = m * vec4(p, 1.0); }";
pub const TEX_FS: &str = "#version 300 es
precision mediump float; uniform sampler2D t; in vec2 v; out vec4 o; void main(){ o = texture(t, v); }";

#[derive(Clone)]
pub struct Buf(WebGlBuffer);
#[derive(Clone)]
pub struct Mesh {
    vao: WebGlVertexArrayObject,
    mode: u32,
    count: i32,
    indexed: bool,
}
/// One attribute: location, components, buffer, per instance?, stride and offset in floats.
pub struct Attr<'a> {
    pub at: u32,
    pub size: i32,
    pub buf: &'a Buf,
    pub inst: bool,
    pub stride: i32,
    pub off: i32,
}
impl<'a> Attr<'a> {
    pub fn new(at: u32, size: i32, buf: &'a Buf) -> Attr<'a> {
        Attr { at, size, buf, inst: false, stride: 0, off: 0 }
    }
}

#[derive(Default)]
struct Owned {
    progs: Vec<WebGlProgram>,
    bufs: Vec<WebGlBuffer>,
    vaos: Vec<WebGlVertexArrayObject>,
    texs: Vec<WebGlTexture>,
}
pub struct Gl {
    pub c: C,
    own: RefCell<Owned>,
}

fn floats(d: &[f32]) -> js_sys::Float32Array {
    js_sys::Float32Array::from(d)
}

impl Gl {
    /// `Err` without WebGL2.
    pub fn new(canvas: &HtmlCanvasElement, keep: bool) -> Result<Gl, String> {
        let o = js_sys::Object::new();
        for (k, v) in [("antialias", true), ("alpha", true), ("preserveDrawingBuffer", keep)] {
            let _ = js_sys::Reflect::set(&o, &k.into(), &v.into());
        }
        let _ = js_sys::Reflect::set(&o, &"powerPreference".into(), &"low-power".into());
        let c = canvas.get_context_with_context_options("webgl2", &o).ok().flatten().and_then(|c| c.dyn_into::<C>().ok()).ok_or("Error creating WebGL context.")?;
        c.enable(C::DEPTH_TEST);
        c.depth_func(C::LEQUAL);
        c.enable(C::BLEND);
        c.blend_func_separate(C::SRC_ALPHA, C::ONE_MINUS_SRC_ALPHA, C::ONE, C::ONE_MINUS_SRC_ALPHA);
        c.clear_color(0.0, 0.0, 0.0, 0.0);
        Ok(Gl { c, own: RefCell::default() })
    }
    pub fn program(&self, vs: &str, fs: &str) -> Result<WebGlProgram, String> {
        let c = &self.c;
        let p = c.create_program().ok_or("WebGL context lost")?;
        self.own.borrow_mut().progs.push(p.clone());
        for (kind, src) in [(C::VERTEX_SHADER, vs), (C::FRAGMENT_SHADER, fs)] {
            let s = c.create_shader(kind).ok_or("WebGL context lost")?;
            c.shader_source(&s, src);
            c.compile_shader(&s);
            c.attach_shader(&p, &s);
            // goes away together with the program
            c.delete_shader(Some(&s));
        }
        c.link_program(&p);
        if c.get_program_parameter(&p, C::LINK_STATUS).is_truthy() { Ok(p) } else { Err(c.get_program_info_log(&p).unwrap_or_default()) }
    }
    pub fn buffer(&self) -> Result<Buf, String> {
        let b = self.c.create_buffer().ok_or("WebGL context lost")?;
        self.own.borrow_mut().bufs.push(b.clone());
        Ok(Buf(b))
    }
    pub fn fill(&self, b: &Buf, d: &[f32]) {
        self.c.bind_buffer(C::ARRAY_BUFFER, Some(&b.0));
        self.c.buffer_data_with_array_buffer_view(C::ARRAY_BUFFER, &floats(d), C::DYNAMIC_DRAW);
    }
    /// Overwrites floats from position `at` on.
    pub fn fill_part(&self, b: &Buf, at: usize, d: &[f32]) {
        self.c.bind_buffer(C::ARRAY_BUFFER, Some(&b.0));
        self.c.buffer_sub_data_with_i32_and_array_buffer_view(C::ARRAY_BUFFER, at as i32 * 4, &floats(d));
    }
    pub fn filled(&self, d: &[f32]) -> Result<Buf, String> {
        let b = self.buffer()?;
        self.fill(&b, d);
        Ok(b)
    }
    pub fn mesh(&self, mode: u32, attrs: &[Attr], index: Option<&[u16]>, count: usize) -> Result<Mesh, String> {
        let c = &self.c;
        let vao = c.create_vertex_array().ok_or("WebGL context lost")?;
        self.own.borrow_mut().vaos.push(vao.clone());
        c.bind_vertex_array(Some(&vao));
        for a in attrs {
            c.bind_buffer(C::ARRAY_BUFFER, Some(&a.buf.0));
            c.enable_vertex_attrib_array(a.at);
            c.vertex_attrib_pointer_with_i32(a.at, a.size, C::FLOAT, false, a.stride * 4, a.off * 4);
            if a.inst {
                c.vertex_attrib_divisor(a.at, 1);
            }
        }
        if let Some(ix) = index {
            let b = self.buffer()?;
            c.bind_buffer(C::ELEMENT_ARRAY_BUFFER, Some(&b.0));
            c.buffer_data_with_array_buffer_view(C::ELEMENT_ARRAY_BUFFER, &js_sys::Uint16Array::from(ix), C::STATIC_DRAW);
        }
        c.bind_vertex_array(None);
        Ok(Mesh { vao, mode, count: count as i32, indexed: index.is_some() })
    }
    pub fn draw(&self, m: &Mesh) {
        self.draw_part(m, 0, m.count)
    }
    /// Vertices `from .. from + n` of a mesh without index.
    pub fn draw_part(&self, m: &Mesh, from: i32, n: i32) {
        self.c.bind_vertex_array(Some(&m.vao));
        if m.indexed {
            self.c.draw_elements_with_i32(m.mode, n, C::UNSIGNED_SHORT, 0);
        } else {
            self.c.draw_arrays(m.mode, from, n);
        }
    }
    pub fn draw_many(&self, m: &Mesh, copies: usize) {
        self.c.bind_vertex_array(Some(&m.vao));
        self.c.draw_elements_instanced_with_i32(m.mode, m.count, C::UNSIGNED_SHORT, 0, copies as i32);
    }
    pub fn set_m(&self, p: &WebGlProgram, name: &str, m: &Mat4) {
        self.c.uniform_matrix4fv_with_f32_array(self.c.get_uniform_location(p, name).as_ref(), false, &m.f32s());
    }
    pub fn set_f(&self, p: &WebGlProgram, name: &str, v: f64) {
        self.c.uniform1f(self.c.get_uniform_location(p, name).as_ref(), v as f32);
    }
    pub fn set_c(&self, p: &WebGlProgram, name: &str, v: [f32; 4]) {
        self.c.uniform4f(self.c.get_uniform_location(p, name).as_ref(), v[0], v[1], v[2], v[3]);
    }
    pub fn texture(&self) -> Result<WebGlTexture, String> {
        let t = self.c.create_texture().ok_or("WebGL context lost")?;
        self.own.borrow_mut().texs.push(t.clone());
        Ok(t)
    }
    /// Copies a canvas into a texture, row 0 at v = 0, with smaller copies for the distance.
    pub fn upload(&self, t: &WebGlTexture, canvas: &HtmlCanvasElement) {
        let c = &self.c;
        c.bind_texture(C::TEXTURE_2D, Some(t));
        let _ = c.tex_image_2d_with_u32_and_u32_and_html_canvas_element(C::TEXTURE_2D, 0, C::RGBA as i32, C::RGBA, C::UNSIGNED_BYTE, canvas);
        c.generate_mipmap(C::TEXTURE_2D);
        c.tex_parameteri(C::TEXTURE_2D, C::TEXTURE_MIN_FILTER, C::LINEAR_MIPMAP_LINEAR as i32);
        c.tex_parameteri(C::TEXTURE_2D, C::TEXTURE_WRAP_S, C::CLAMP_TO_EDGE as i32);
        c.tex_parameteri(C::TEXTURE_2D, C::TEXTURE_WRAP_T, C::CLAMP_TO_EDGE as i32);
        if c.get_extension("EXT_texture_filter_anisotropic").ok().flatten().is_some() {
            const ANISO: u32 = 0x84FE;
            const MAX_ANISO: u32 = 0x84FF;
            let max = c.get_parameter(MAX_ANISO).ok().and_then(|v| v.as_f64()).unwrap_or(1.0);
            c.tex_parameterf(C::TEXTURE_2D, ANISO, max.min(8.0) as f32);
        }
    }
    pub fn clear(&self) {
        self.c.depth_mask(true);
        self.c.clear(C::COLOR_BUFFER_BIT | C::DEPTH_BUFFER_BIT);
    }
    pub fn free(&self) {
        let o = std::mem::take(&mut *self.own.borrow_mut());
        self.c.bind_vertex_array(None);
        o.vaos.iter().for_each(|x| self.c.delete_vertex_array(Some(x)));
        o.bufs.iter().for_each(|x| self.c.delete_buffer(Some(x)));
        o.texs.iter().for_each(|x| self.c.delete_texture(Some(x)));
        o.progs.iter().for_each(|x| self.c.delete_program(Some(x)));
        if let Ok(Some(e)) = self.c.get_extension("WEBGL_lose_context") {
            e.unchecked_into::<web_sys::WebglLoseContext>().lose_context();
        }
    }
}

/// CSS colour as shader floats; `a` replaces its opacity.
pub fn rgba(css: &str, a: f64) -> [f32; 4] {
    let (r, g, b, _) = crate::viz::rgba(css);
    [(r / 255.0) as f32, (g / 255.0) as f32, (b / 255.0) as f32, a as f32]
}

/// Points of a sphere (radius 1) around the y axis with texture coordinates (u from west to east, v from north to south).
pub fn sphere(across: u16, down: u16) -> (Vec<f32>, Vec<f32>, Vec<u16>) {
    let (mut pos, mut uv, mut ix) = (vec![], vec![], vec![]);
    for y in 0..=down {
        for x in 0..=across {
            let (u, v) = (x as f64 / across as f64, y as f64 / down as f64);
            let (phi, th) = (u * std::f64::consts::TAU, v * std::f64::consts::PI);
            pos.extend([-phi.cos() * th.sin(), th.cos(), phi.sin() * th.sin()].map(|c| c as f32));
            uv.extend([u as f32, v as f32]);
        }
    }
    let w = across + 1;
    for y in 0..down {
        for x in 0..across {
            let a = y * w + x;
            ix.extend([a, a + w, a + 1, a + 1, a + w, a + w + 1]);
        }
    }
    (pos, uv, ix)
}
/// Flat ring in the xy plane as a triangle strip.
pub fn ring(r0: f64, r1: f64, parts: usize) -> Vec<f32> {
    let edge = |i: usize, r: f64| {
        let a = std::f64::consts::TAU * i as f64 / parts as f64;
        [(r * a.cos()) as f32, (r * a.sin()) as f32, 0.0]
    };
    (0..=parts).flat_map(|i| [edge(i, r0), edge(i, r1)]).flatten().collect()
}
