//! Vectors, 4×4 matrices (column-major, as WebGL reads them), camera and picking rays. Free of web-sys.
pub type V3 = [f64; 3];

pub fn add(a: V3, b: V3) -> V3 {
    [a[0] + b[0], a[1] + b[1], a[2] + b[2]]
}
pub fn sub(a: V3, b: V3) -> V3 {
    [a[0] - b[0], a[1] - b[1], a[2] - b[2]]
}
pub fn scale(a: V3, k: f64) -> V3 {
    [a[0] * k, a[1] * k, a[2] * k]
}
pub fn dot(a: V3, b: V3) -> f64 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}
pub fn cross(a: V3, b: V3) -> V3 {
    [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]]
}
pub fn len(a: V3) -> f64 {
    dot(a, a).sqrt()
}
/// The zero vector stays zero.
pub fn norm(a: V3) -> V3 {
    let l = len(a);
    if l == 0.0 { a } else { scale(a, 1.0 / l) }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Mat4(pub [f64; 16]);

impl Mat4 {
    pub fn perspective(fov_deg: f64, aspect: f64, near: f64, far: f64) -> Mat4 {
        let f = 1.0 / (fov_deg.to_radians() / 2.0).tan();
        let mut m = [0.0; 16];
        m[0] = f / aspect;
        m[5] = f;
        m[10] = (far + near) / (near - far);
        m[11] = -1.0;
        m[14] = 2.0 * far * near / (near - far);
        Mat4(m)
    }
    /// Columns: three axes and a position.
    pub fn basis(x: V3, y: V3, z: V3, p: V3) -> Mat4 {
        Mat4([x[0], x[1], x[2], 0.0, y[0], y[1], y[2], 0.0, z[0], z[1], z[2], 0.0, p[0], p[1], p[2], 1.0])
    }
    /// Places an object at `p` whose +z looks along `dir`.
    pub fn facing(p: V3, dir: V3) -> Mat4 {
        let z = norm(dir);
        let up = if z[1].abs() > 0.9999 { [0.0, 0.0, 1.0] } else { [0.0, 1.0, 0.0] };
        let x = norm(cross(up, z));
        Mat4::basis(x, cross(z, x), z, p)
    }
    pub fn mul(&self, b: &Mat4) -> Mat4 {
        let mut m = [0.0; 16];
        for c in 0..4 {
            for r in 0..4 {
                m[c * 4 + r] = (0..4).map(|k| self.0[k * 4 + r] * b.0[c * 4 + k]).sum();
            }
        }
        Mat4(m)
    }
    /// x, y, z after the perspective division, and w.
    pub fn project(&self, p: V3) -> (V3, f64) {
        let m = &self.0;
        let c = |r: usize| m[r] * p[0] + m[4 + r] * p[1] + m[8 + r] * p[2] + m[12 + r];
        let w = c(3);
        ([c(0) / w, c(1) / w, c(2) / w], w)
    }
    pub fn f32s(&self) -> [f32; 16] {
        self.0.map(|v| v as f32)
    }
}

/// A perspective camera that looks at a point; up is +y.
#[derive(Clone, Copy, Debug)]
pub struct Camera {
    pub pos: V3,
    pub target: V3,
    pub fov: f64,
    pub aspect: f64,
    pub near: f64,
    pub far: f64,
}
#[derive(Clone, Copy, Debug)]
pub struct Ray {
    pub from: V3,
    /// Length 1.
    pub dir: V3,
}
impl Camera {
    /// (right, up, forward), each of length 1.
    pub fn axes(&self) -> (V3, V3, V3) {
        let f = norm(sub(self.target, self.pos));
        let up = if f[1].abs() > 0.999_999_9 { [0.0, 0.0, -f[1].signum()] } else { [0.0, 1.0, 0.0] };
        let r = norm(cross(f, up));
        (r, cross(r, f), f)
    }
    pub fn view(&self) -> Mat4 {
        let (r, u, f) = self.axes();
        let p = self.pos;
        Mat4([r[0], u[0], -f[0], 0.0, r[1], u[1], -f[1], 0.0, r[2], u[2], -f[2], 0.0, -dot(r, p), -dot(u, p), dot(f, p), 1.0])
    }
    pub fn proj(&self) -> Mat4 {
        Mat4::perspective(self.fov, self.aspect, self.near, self.far)
    }
    /// Projection × view.
    pub fn matrix(&self) -> Mat4 {
        self.proj().mul(&self.view())
    }
    /// Ray through a point of the picture: x, y from -1 to 1, y up.
    pub fn ray(&self, x: f64, y: f64) -> Ray {
        let (r, u, f) = self.axes();
        let h = (self.fov.to_radians() / 2.0).tan();
        Ray { from: self.pos, dir: norm(add(f, add(scale(r, x * h * self.aspect), scale(u, y * h)))) }
    }
    /// Pixel position in a picture of w × h.
    pub fn screen(&self, p: V3, w: f64, h: f64) -> (f64, f64) {
        let (n, _) = self.matrix().project(p);
        ((n[0] + 1.0) * w / 2.0, (1.0 - n[1]) * h / 2.0)
    }
}
impl Ray {
    pub fn at(&self, t: f64) -> V3 {
        add(self.from, scale(self.dir, t))
    }
    /// (distance of the point from the ray, distance along the ray); `None` behind the start.
    pub fn near_point(&self, p: V3) -> Option<(f64, f64)> {
        let v = sub(p, self.from);
        let t = dot(v, self.dir);
        (t >= 0.0).then(|| (len(sub(v, scale(self.dir, t))), t))
    }
    /// Distance to the first hit of a sphere, also from inside.
    pub fn sphere(&self, c: V3, r: f64) -> Option<f64> {
        let v = sub(c, self.from);
        let t = dot(v, self.dir);
        let d2 = dot(v, v) - t * t;
        let h2 = r * r - d2;
        if h2 < 0.0 {
            return None;
        }
        let h = h2.sqrt();
        [t - h, t + h].into_iter().find(|t| *t >= 0.0)
    }
    /// Where the ray meets the plane through `p` with normal `n`.
    pub fn plane(&self, p: V3, n: V3) -> Option<V3> {
        let d = dot(self.dir, n);
        if d.abs() < 1e-9 {
            return None;
        }
        let t = dot(sub(p, self.from), n) / d;
        (t >= 0.0).then(|| self.at(t))
    }
    /// Smallest distance between the ray and the segment a–b.
    pub fn near_segment(&self, a: V3, b: V3) -> f64 {
        let (e, v) = (sub(b, a), sub(a, self.from));
        let (ee, ed, ev, dv) = (dot(e, e), dot(e, self.dir), dot(e, v), dot(self.dir, v));
        let den = ee - ed * ed;
        let s = if den > 1e-12 { ((ed * dv - ev) / den).clamp(0.0, 1.0) } else { 0.0 };
        let on_ray = |s: f64| {
            let p = add(a, scale(e, s));
            len(sub(p, self.at(dot(sub(p, self.from), self.dir).max(0.0))))
        };
        // behind the start the nearest point of the segment is the one nearest to the start itself
        if dot(sub(add(a, scale(e, s)), self.from), self.dir) < 0.0 && ee > 0.0 {
            return on_ray((-ev / ee).clamp(0.0, 1.0)).min(on_ray(0.0)).min(on_ray(1.0));
        }
        on_ray(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn cam() -> Camera {
        Camera { pos: [3.0, 2.0, 5.0], target: [0.5, -0.5, 0.0], fov: 40.0, aspect: 1.6, near: 0.05, far: 50.0 }
    }
    fn close(a: V3, b: V3) {
        assert!(len(sub(a, b)) < 1e-9, "{a:?} {b:?}");
    }
    #[test]
    fn the_target_is_in_the_middle_and_right_is_right() {
        let c = cam();
        let (x, y) = c.screen(c.target, 800.0, 500.0);
        assert!((x - 400.0).abs() < 1e-9 && (y - 250.0).abs() < 1e-9);
        let (r, u, _) = c.axes();
        assert!(c.screen(add(c.target, r), 800.0, 500.0).0 > 400.0);
        assert!(c.screen(add(c.target, u), 800.0, 500.0).1 < 250.0);
    }
    #[test]
    fn near_and_far_planes_map_to_the_clip_limits() {
        let c = cam();
        let (_, _, f) = c.axes();
        assert!((c.matrix().project(add(c.pos, scale(f, c.near))).0[2] + 1.0).abs() < 1e-9);
        assert!((c.matrix().project(add(c.pos, scale(f, c.far))).0[2] - 1.0).abs() < 1e-9);
    }
    #[test]
    fn a_ray_goes_through_the_point_drawn_there() {
        let c = cam();
        for p in [[0.0, 0.0, 0.0], [1.0, -1.0, 0.5], [-1.0, 0.7, -2.0]] {
            let (n, _) = c.matrix().project(p);
            assert!(c.ray(n[0], n[1]).near_point(p).unwrap().0 < 1e-9);
        }
    }
    #[test]
    fn looking_straight_down_still_gives_axes() {
        let c = Camera { pos: [0.0, 5.0, 0.0], target: [0.0; 3], ..cam() };
        let (r, u, f) = c.axes();
        for v in [r, u, f] {
            assert!((len(v) - 1.0).abs() < 1e-9);
        }
        assert!(dot(r, u).abs() < 1e-9);
    }
    #[test]
    fn hits() {
        let r = Ray { from: [0.0; 3], dir: [0.0, 0.0, -1.0] };
        assert_eq!(r.sphere([0.0, 0.0, -5.0], 1.0), Some(4.0));
        assert_eq!(r.sphere([0.0, 0.0, 0.0], 1.0), Some(1.0));
        assert_eq!(r.sphere([0.0, 0.0, 5.0], 1.0), None);
        assert_eq!(r.sphere([1.5, 0.0, -5.0], 1.0), None);
        assert!(r.near_point([0.0, 0.0, 1.0]).is_none());
        close(r.plane([7.0, 7.0, -2.0], [0.0, 0.0, 1.0]).unwrap(), [0.0, 0.0, -2.0]);
        assert!(r.plane([0.0, 1.0, 0.0], [0.0, 1.0, 0.0]).is_none());
        assert!((r.near_segment([-1.0, 0.5, -3.0], [1.0, 0.5, -3.0]) - 0.5).abs() < 1e-9);
        assert!((r.near_segment([2.0, 0.0, -3.0], [4.0, 0.0, -3.0]) - 2.0).abs() < 1e-9);
        assert!((r.near_segment([0.0, 1.0, 1.0], [0.0, 1.0, 9.0]) - 2f64.sqrt()).abs() < 1e-9);
    }
    #[test]
    fn facing_points_z_along_the_direction() {
        for d in [[1.0, 2.0, -0.5], [0.0, 1.0, 0.0], [0.0, -3.0, 0.0]] {
            let m = Mat4::facing([4.0, 5.0, 6.0], d);
            close(sub(m.project([0.0, 0.0, 1.0]).0, [4.0, 5.0, 6.0]), norm(d));
        }
        let one = Mat4::basis([1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0], [0.0; 3]);
        let m = Mat4::facing([1.0, 2.0, 3.0], [0.0, 0.0, 1.0]);
        assert_eq!(m.mul(&one), m);
        assert_eq!(one.mul(&m), m);
    }
}
