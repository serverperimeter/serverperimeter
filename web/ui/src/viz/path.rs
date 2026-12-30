//! Values of a path's `d`, written as d3-shape and d3-path do (three decimals).
use std::f64::consts::{FRAC_PI_2, PI, TAU};
use std::fmt::Write;

const EPS: f64 = 1e-12;

fn r3(v: f64) -> f64 {
    (v * 1000.0 + 0.5).floor() / 1000.0 + 0.0
}
/// Path under construction.
#[derive(Default)]
pub struct Path {
    pub d: String,
    start: (f64, f64),
    at: Option<(f64, f64)>,
}
impl Path {
    pub fn go(&mut self, x: f64, y: f64) {
        let _ = write!(self.d, "M{},{}", r3(x), r3(y));
        self.start = (x, y);
        self.at = Some((x, y));
    }
    pub fn to(&mut self, x: f64, y: f64) {
        let _ = write!(self.d, "L{},{}", r3(x), r3(y));
        self.at = Some((x, y));
    }
    pub fn curve(&mut self, x1: f64, y1: f64, x2: f64, y2: f64, x: f64, y: f64) {
        let _ = write!(self.d, "C{},{},{},{},{},{}", r3(x1), r3(y1), r3(x2), r3(y2), r3(x), r3(y));
        self.at = Some((x, y));
    }
    pub fn close(&mut self) {
        if self.at.is_some() {
            self.at = Some(self.start);
            self.d.push('Z');
        }
    }
    /// Arc around (x, y) from angle a0 to a1, as `CanvasRenderingContext2D.arc`.
    fn arc(&mut self, (x, y): (f64, f64), r: f64, a0: f64, a1: f64, ccw: bool) {
        let (dx, dy) = (r * a0.cos(), r * a0.sin());
        let (x0, y0) = (x + dx, y + dy);
        match self.at {
            None => self.go(x0, y0),
            Some((px, py)) if (px - x0).abs() > 1e-6 || (py - y0).abs() > 1e-6 => self.to(x0, y0),
            _ => {}
        }
        if r == 0.0 {
            return;
        }
        let mut da = if ccw { a0 - a1 } else { a1 - a0 };
        if da < 0.0 {
            da = da % TAU + TAU;
        }
        let (r, cw) = (r3(r), !ccw as u8);
        if da > TAU - 1e-6 {
            let _ = write!(self.d, "A{r},{r},0,1,{cw},{},{}A{r},{r},0,1,{cw},{},{}", r3(x - dx), r3(y - dy), r3(x0), r3(y0));
            self.at = Some((x0, y0));
        } else if da > 1e-6 {
            let end = (x + a1.cos() * (dx.hypot(dy)), y + a1.sin() * (dx.hypot(dy)));
            let _ = write!(self.d, "A{r},{r},0,{},{cw},{},{}", (da >= PI) as u8, r3(end.0), r3(end.1));
            self.at = Some(end);
        }
    }
}

pub fn line(pts: &[(f64, f64)], monotone: bool) -> String {
    let mut p = Path::default();
    run(&mut p, pts.iter().copied(), monotone, false);
    if pts.len() == 1 {
        p.close();
    }
    p.d
}
/// (x, y0, y1)
pub fn area(pts: &[(f64, f64, f64)], monotone: bool) -> String {
    let mut p = Path::default();
    if !pts.is_empty() {
        run(&mut p, pts.iter().map(|q| (q.0, q.2)), monotone, false);
        run(&mut p, pts.iter().rev().map(|q| (q.0, q.1)), monotone, true);
        p.close();
    }
    p.d
}
/// One line; `join`: goes on from where the path is.
fn run(p: &mut Path, pts: impl Iterator<Item = (f64, f64)>, monotone: bool, join: bool) {
    let mut n = 0;
    let (mut a, mut b, mut t0) = ((0.0, 0.0), (0.0, 0.0), 0.0);
    let bend = |p: &mut Path, a: (f64, f64), b: (f64, f64), t0: f64, t1: f64| {
        let dx = (b.0 - a.0) / 3.0;
        p.curve(a.0 + dx, a.1 + dx * t0, b.0 - dx, b.1 - dx * t1, b.0, b.1);
    };
    for c in pts {
        if n == 0 {
            if join { p.to(c.0, c.1) } else { p.go(c.0, c.1) }
        } else if !monotone {
            p.to(c.0, c.1);
        } else {
            if c == b {
                continue;
            }
            if n > 1 {
                let t1 = slope3(a, b, c);
                if n == 2 {
                    t0 = slope2(a, b, t1);
                }
                bend(p, a, b, t0, t1);
                t0 = t1;
            }
        }
        (a, b) = (b, c);
        n += 1;
    }
    if monotone && n == 2 {
        p.to(b.0, b.1);
    } else if monotone && n > 2 {
        bend(p, a, b, t0, slope2(a, b, t0));
    }
}
fn slope3(a: (f64, f64), b: (f64, f64), c: (f64, f64)) -> f64 {
    let (h0, h1) = (b.0 - a.0, c.0 - b.0);
    let div = |h: f64, other: f64| if h != 0.0 { h } else if other < 0.0 { -0.0 } else { 0.0 };
    let (s0, s1) = ((b.1 - a.1) / div(h0, h1), (c.1 - b.1) / div(h1, h0));
    let p = (s0 * h1 + s1 * h0) / (h0 + h1);
    if s0.is_nan() || s1.is_nan() || p.is_nan() {
        return 0.0;
    }
    let sign = |v: f64| if v < 0.0 { -1.0 } else { 1.0 };
    (sign(s0) + sign(s1)) * s0.abs().min(s1.abs()).min(0.5 * p.abs())
}
fn slope2(a: (f64, f64), b: (f64, f64), t: f64) -> f64 {
    let h = b.0 - a.0;
    if h != 0.0 { (3.0 * (b.1 - a.1) / h - t) / 2.0 } else { t }
}

/// d3.arc: radii, angles in radians from 12 o'clock, padAngle, cornerRadius
pub fn arc(r0: f64, r1: f64, a0: f64, a1: f64, pad: f64, corner: f64) -> String {
    arc_pad(r0, r1, a0, a1, pad, corner, None)
}
struct Corner {
    c: (f64, f64),
    p0: (f64, f64),
    p1: (f64, f64),
}
/// `arc` with padRadius; `None`: √(r0² + r1²).
pub fn arc_pad(r0: f64, r1: f64, a0: f64, a1: f64, pad: f64, corner: f64, pad_radius: Option<f64>) -> String {
    const O: (f64, f64) = (0.0, 0.0);
    let (r0, r1) = if r1 < r0 { (r1, r0) } else { (r0, r1) };
    let (a0, a1) = (a0 - FRAC_PI_2, a1 - FRAC_PI_2);
    let (da, cw) = ((a1 - a0).abs(), a1 > a0);
    let on = |r: f64, a: f64| (r * a.cos(), r * a.sin());
    let mut p = Path::default();
    if r1 <= EPS || r1.is_nan() {
        p.go(0.0, 0.0);
        p.close();
        return p.d;
    }
    if da > TAU - EPS {
        let q = on(r1, a0);
        p.go(q.0, q.1);
        p.arc(O, r1, a0, a1, !cw);
        if r0 > EPS {
            let q = on(r0, a1);
            p.go(q.0, q.1);
            p.arc(O, r0, a1, a0, cw);
        }
        p.close();
        return p.d;
    }
    let (mut a01, mut a11, mut a00, mut a10, mut da0, mut da1) = (a0, a1, a0, a1, da, da);
    let ap = pad / 2.0;
    let rp = if ap > EPS { pad_radius.unwrap_or_else(|| r0.hypot(r1)) } else { 0.0 };
    let rc = ((r1 - r0).abs() / 2.0).min(corner);
    let (mut rc0, mut rc1) = (rc, rc);
    if rp > EPS {
        let asin = |v: f64| v.clamp(-1.0, 1.0).asin();
        let s = if cw { 1.0 } else { -1.0 };
        let (p0, p1) = (asin(rp / r0 * ap.sin()), asin(rp / r1 * ap.sin()));
        da0 -= p0 * 2.0;
        if da0 > EPS {
            a00 += p0 * s;
            a10 -= p0 * s;
        } else {
            da0 = 0.0;
            a00 = (a0 + a1) / 2.0;
            a10 = a00;
        }
        da1 -= p1 * 2.0;
        if da1 > EPS {
            a01 += p1 * s;
            a11 -= p1 * s;
        } else {
            da1 = 0.0;
            a01 = (a0 + a1) / 2.0;
            a11 = a01;
        }
    }
    let (q01, q10, q11, q00) = (on(r1, a01), on(r0, a10), on(r1, a11), on(r0, a00));
    if rc > EPS && da < PI {
        if let Some(oc) = intersect(q01, q00, q11, q10) {
            let (ax, ay, bx, by) = (q01.0 - oc.0, q01.1 - oc.1, q11.0 - oc.0, q11.1 - oc.1);
            let kc = 1.0 / (((ax * bx + ay * by) / (ax.hypot(ay) * bx.hypot(by))).clamp(-1.0, 1.0).acos() / 2.0).sin();
            let lc = oc.0.hypot(oc.1);
            rc0 = rc.min((r0 - lc) / (kc - 1.0));
            rc1 = rc.min((r1 - lc) / (kc + 1.0));
        } else {
            (rc0, rc1) = (0.0, 0.0);
        }
    }
    let ang = |v: (f64, f64)| v.1.atan2(v.0);
    let sum = |a: (f64, f64), b: (f64, f64)| (a.0 + b.0, a.1 + b.1);
    // two rounded corners and what lies between them
    let round = |p: &mut Path, t0: Corner, t1: Corner, r: f64, rcx: f64, back: bool| {
        if rcx < rc {
            p.arc(t0.c, rcx, ang(t0.p0), ang(t1.p0), !cw);
        } else {
            p.arc(t0.c, rcx, ang(t0.p0), ang(t0.p1), !cw);
            p.arc(O, r, ang(sum(t0.c, t0.p1)), ang(sum(t1.c, t1.p1)), if back { cw } else { !cw });
            p.arc(t1.c, rcx, ang(t1.p1), ang(t1.p0), !cw);
        }
    };
    if da1 <= EPS {
        p.go(q01.0, q01.1);
    } else if rc1 > EPS {
        let (t0, t1) = (corner_at(q00, q01, r1, rc1, cw), corner_at(q11, q10, r1, rc1, cw));
        let s = sum(t0.c, t0.p0);
        p.go(s.0, s.1);
        round(&mut p, t0, t1, r1, rc1, false);
    } else {
        p.go(q01.0, q01.1);
        p.arc(O, r1, a01, a11, !cw);
    }
    if r0 <= EPS || da0 <= EPS {
        p.to(q10.0, q10.1);
    } else if rc0 > EPS {
        let (t0, t1) = (corner_at(q10, q11, r0, -rc0, cw), corner_at(q01, q00, r0, -rc0, cw));
        let s = sum(t0.c, t0.p0);
        p.to(s.0, s.1);
        round(&mut p, t0, t1, r0, rc0, true);
    } else {
        p.arc(O, r0, a10, a00, cw);
    }
    p.close();
    p.d
}
fn intersect(a: (f64, f64), b: (f64, f64), c: (f64, f64), d: (f64, f64)) -> Option<(f64, f64)> {
    let (x10, y10, x32, y32) = (b.0 - a.0, b.1 - a.1, d.0 - c.0, d.1 - c.1);
    let t = y32 * x10 - x32 * y10;
    if t * t < EPS {
        return None;
    }
    let t = (x32 * (a.1 - c.1) - y32 * (a.0 - c.0)) / t;
    Some((a.0 + t * x10, a.1 + t * y10))
}
/// Circle of radius `rc` touching the line and the circle `r1` (http://mathworld.wolfram.com/Circle-LineIntersection.html).
fn corner_at(a: (f64, f64), b: (f64, f64), r1: f64, rc: f64, cw: bool) -> Corner {
    let (x01, y01) = (a.0 - b.0, a.1 - b.1);
    let lo = if cw { rc } else { -rc } / x01.hypot(y01);
    let (ox, oy) = (lo * y01, -lo * x01);
    let (x11, y11, x10, y10) = (a.0 + ox, a.1 + oy, b.0 + ox, b.1 + oy);
    let (x00, y00) = ((x11 + x10) / 2.0, (y11 + y10) / 2.0);
    let (dx, dy) = (x10 - x11, y10 - y11);
    let (d2, r, det) = (dx * dx + dy * dy, r1 - rc, x11 * y10 - x10 * y11);
    let d = if dy < 0.0 { -1.0 } else { 1.0 } * (r * r * d2 - det * det).max(0.0).sqrt();
    let (c0, c1) = (((det * dy - dx * d) / d2, (-det * dx - dy * d) / d2), ((det * dy + dx * d) / d2, (-det * dx + dy * d) / d2));
    let far = |c: (f64, f64)| (c.0 - x00).powi(2) + (c.1 - y00).powi(2);
    let c = if far(c0) > far(c1) { c1 } else { c0 };
    Corner { c, p0: (-ox, -oy), p1: (c.0 * (r1 / r - 1.0), c.1 * (r1 / r - 1.0)) }
}

/// d3.pie with sort(null): (start, end) angle of each value
pub fn pie(v: &[f64], pad: f64) -> Vec<(f64, f64)> {
    let sum: f64 = v.iter().filter(|x| **x > 0.0).sum();
    let p = pad.min(TAU / v.len().max(1) as f64);
    let k = if sum > 0.0 { (TAU - v.len() as f64 * p) / sum } else { 0.0 };
    let mut a = 0.0;
    v.iter()
        .map(|x| {
            let s = a;
            a += if *x > 0.0 { x * k } else { 0.0 } + p;
            (s, a)
        })
        .collect()
}
/// d3.stack: for every series the (y0, y1) of every row; `rows[row][series]`
pub fn stack(rows: &[Vec<f64>]) -> Vec<Vec<(f64, f64)>> {
    let mut base = vec![0.0; rows.len()];
    (0..rows.first().map_or(0, Vec::len))
        .map(|s| {
            rows.iter()
                .zip(&mut base)
                .map(|(r, b)| {
                    let y0 = *b;
                    *b += r.get(s).copied().filter(|v| !v.is_nan()).unwrap_or(0.0);
                    (y0, *b)
                })
                .collect()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    const P: [(f64, f64); 5] = [(0., 5.), (10., 9.), (20., 9.), (25., 2.), (40., 3.)];
    #[test]
    fn lines_as_d3() {
        assert_eq!(line(&P, false), "M0,5L10,9L20,9L25,2L40,3");
        assert_eq!(line(&P, true), "M0,5C3.333,7,6.667,9,10,9C13.333,9,16.667,9,20,9C21.667,9,23.333,2,25,2C30,2,35,2.5,40,3");
        assert_eq!(line(&P[..2], true), "M0,5L10,9");
        assert_eq!(line(&P[..1], true), "M0,5Z");
        assert_eq!(line(&[], true), "");
        assert_eq!(line(&[(0., 1.), (0., 5.), (0., 2.)], true), "M0,1C0,1,0,5,0,5C0,5,0,2,0,2");
    }
    #[test]
    fn areas_as_d3() {
        let a = P.map(|p| (p.0, 20.0, p.1));
        assert_eq!(area(&a, false), "M0,5L10,9L20,9L25,2L40,3L40,20L25,20L20,20L10,20L0,20Z");
        assert_eq!(area(&a, true), "M0,5C3.333,7,6.667,9,10,9C13.333,9,16.667,9,20,9C21.667,9,23.333,2,25,2C30,2,35,2.5,40,3L40,20C35,20,30,20,25,20C23.333,20,21.667,20,20,20C16.667,20,13.333,20,10,20C6.667,20,3.333,20,0,20Z");
    }
    #[test]
    fn arcs_as_d3() {
        assert_eq!(arc(30., 50., 0.2, 1.4, 0., 0.), "M9.933,-49.003A50,50,0,0,1,49.272,-8.498L29.563,-5.099A30,30,0,0,0,5.96,-29.402Z");
        assert_eq!(arc(30., 50., 0.2, 1.4, 0.03, 0.), "M10.789,-48.822A50,50,0,0,1,49.116,-9.359L29.402,-5.959A30,30,0,0,0,6.815,-29.216Z");
        assert_eq!(
            arc(30., 50., 0.2, 4.4, 0.03, 4.),
            "M9.945,-44.655A4,4,0,0,1,15.07,-47.675A50,50,0,1,1,-45.684,20.322A4,4,0,0,1,-43.258,14.89L-31.751,11.174A4,4,0,0,1,-26.931,13.218A30,30,0,1,0,10.114,-28.244A4,4,0,0,1,7.542,-32.804Z"
        );
        assert_eq!(arc(0., 50., 0., TAU, 0., 0.), "M0,-50A50,50,0,1,1,0,50A50,50,0,1,1,0,-50Z");
        assert_eq!(arc(30., 50., 0., TAU, 0.02, 0.), "M0,-50A50,50,0,1,1,0,50A50,50,0,1,1,0,-50M0,-30A30,30,0,1,0,0,30A30,30,0,1,0,0,-30Z");
        assert_eq!(
            arc(30., 50., 1., 1.5, 0.02, 9.),
            "M33.86,-21.048A9,9,0,0,1,47.222,-16.433A50,50,0,0,1,47.667,-15.096A9,9,0,0,1,39.723,-3.402L37.668,-3.256A9,9,0,0,1,28.486,-9.41A30,30,0,0,0,28.453,-9.509A9,9,0,0,1,32.126,-19.935Z"
        );
        assert_eq!(arc(0., 50., 1., 1.5, 0.02, 0.), "M42.342,-26.593A50,50,0,0,1,49.837,-4.035L0,0Z");
        assert_eq!(arc_pad(30., 50., 1., 1.5, 0.004, 0., Some(300.)), "M42.395,-26.508A50,50,0,0,1,49.829,-4.135L29.876,-2.72A30,30,0,0,0,25.563,-15.701Z");
    }
    #[test]
    fn pie_and_stack() {
        let p = pie(&[3., 1., 0., 4.], 0.02);
        let want = [(0., 2.3461944901923446), (2.3461944901923446, 3.1415926535897927), (3.1415926535897927, 3.1615926535897927), (3.1615926535897927, TAU)];
        assert!(p.iter().zip(want).all(|(a, b)| (a.0 - b.0).abs() < 1e-9 && (a.1 - b.1).abs() < 1e-9), "{p:?}");
        assert_eq!(stack(&[vec![1., 2.], vec![3., 4.]]), [vec![(0., 1.), (0., 3.)], vec![(1., 3.), (3., 7.)]]);
    }
}
