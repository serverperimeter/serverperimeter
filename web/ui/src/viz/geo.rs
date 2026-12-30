//! World map: TopoJSON, the Natural Earth projection, and the paths d3.geoPath draws with it.
use super::path::Path;
use crate::json::{Jx, Value};
use std::f64::consts::PI;

type Pt = (f64, f64);

/// Rings (lon, lat) of every country of /static/vendor/countries-110m.json: (numeric id, name, polygons → rings → points).
pub struct Land {
    pub id: String,
    pub name: String,
    pub polys: Vec<Vec<Vec<Pt>>>,
}
/// Countries and the borders between them.
pub struct Atlas {
    pub lands: std::rc::Rc<Vec<Land>>,
    pub borders: Vec<Vec<Pt>>,
}

/// Reads a TopoJSON file: arcs are chains of differences on a grid; ~i is arc i backwards.
pub fn parse_atlas(w: &Value) -> Option<Atlas> {
    let pair = |v: &Value| Some((v.at(0).n()?, v.at(1).n()?));
    let t = w.g("transform");
    let (scale, shift) = if t.is_object() { (pair(t.g("scale"))?, pair(t.g("translate"))?) } else { ((1.0, 1.0), (0.0, 0.0)) };
    let delta = t.is_object();
    let arcs: Vec<Vec<Pt>> = w
        .g("arcs")
        .arr()
        .iter()
        .map(|a| {
            let (mut x, mut y) = (0.0, 0.0);
            a.arr()
                .iter()
                .map(|p| {
                    let (dx, dy) = (p.at(0).f(), p.at(1).f());
                    (x, y) = if delta { (x + dx, y + dy) } else { (dx, dy) };
                    (x * scale.0 + shift.0, y * scale.1 + shift.1)
                })
                .collect()
        })
        .collect();
    let list = w.g("objects").g("countries").g("geometries").arr();
    // first and last country at every arc: a border has two different ones
    let mut sides: Vec<Option<(usize, usize)>> = vec![None; arcs.len()];
    let mut lands = Vec::with_capacity(list.len());
    for (i, g) in list.iter().enumerate() {
        let mut ring = |r: &Value| -> Option<Vec<Pt>> {
            let mut l: Vec<Pt> = vec![];
            for a in r.arr() {
                let a = a.as_i64()?;
                let k = if a < 0 { !a } else { a } as usize;
                let arc = arcs.get(k)?;
                sides[k] = Some((sides[k].map_or(i, |s| s.0), i));
                l.pop(); // where the last arc ended this one begins
                if a < 0 { l.extend(arc.iter().rev()) } else { l.extend(arc) }
            }
            Some(l)
        };
        let mut poly = |p: &Value| p.arr().iter().map(&mut ring).collect::<Option<Vec<_>>>();
        let polys = match g.g("type").s() {
            "Polygon" => vec![poly(g.g("arcs"))?],
            "MultiPolygon" => g.g("arcs").arr().iter().map(poly).collect::<Option<_>>()?,
            _ => vec![],
        };
        lands.push(Land { id: g.g("id").text(), name: g.g("properties").g("name").text(), polys });
    }
    let borders = arcs.into_iter().zip(sides).filter(|x| x.1.is_some_and(|s| s.0 != s.1)).map(|x| x.0).collect();
    (!lands.is_empty()).then(|| Atlas { lands: std::rc::Rc::new(lands), borders })
}

/// Natural Earth projection fitted into w × h, as d3.geoNaturalEarth1().fitSize
#[derive(Clone, Copy, Debug)]
pub struct Projection {
    pub k: f64,
    pub x: f64,
    pub y: f64,
}
fn raw(l: f64, p: f64) -> Pt {
    let p2 = p * p;
    let p4 = p2 * p2;
    (
        l * (0.8707 - 0.131979 * p2 + p4 * (-0.013791 + p4 * (0.003971 * p2 - 0.001529 * p4))),
        p * (1.007226 + p2 * (0.015085 + p4 * (-0.044475 + 0.028874 * p2 - 0.005916 * p4))),
    )
}
impl Projection {
    pub fn fit(w: f64, h: f64) -> Self {
        let (x, y) = (raw(PI, 0.0).0, raw(0.0, PI / 2.0).1);
        Projection { k: (w / (2.0 * x)).min(h / (2.0 * y)), x: w / 2.0, y: h / 2.0 }
    }
    fn rad(&self, l: f64, p: f64) -> Pt {
        let q = raw(l, p);
        (self.x + self.k * q.0, self.y - self.k * q.1)
    }
    pub fn at(&self, lon: f64, lat: f64) -> Pt {
        self.rad(lon.to_radians(), lat.to_radians())
    }
    /// `None` outside the globe.
    pub fn invert(&self, x: f64, y: f64) -> Option<Pt> {
        let (x, y) = ((x - self.x) / self.k, (self.y - y) / self.k);
        let mut p = y;
        for _ in 0..25 {
            let p2 = p * p;
            let p4 = p2 * p2;
            let d = (raw(0.0, p).1 - y) / (1.007226 + p2 * (0.015085 * 3.0 + p4 * (-0.044475 * 7.0 + 0.028874 * 9.0 * p2 - 0.005916 * 11.0 * p4)));
            p -= d;
            if d.abs() < 1e-6 {
                break;
            }
        }
        let l = x / raw(1.0, p).0;
        (l.abs() <= PI + 1e-9 && p.abs() <= PI / 2.0 + 1e-9).then(|| (l.to_degrees(), p.to_degrees()))
    }
    /// Outline of the globe.
    pub fn sphere(&self) -> String {
        let mut o = Path::default();
        self.ring(&mut o, &[(-180.0, 90.0), (0.0, 90.0), (180.0, 90.0), (180.0, 0.0), (180.0, -90.0), (0.0, -90.0), (-180.0, -90.0), (-180.0, 0.0)]);
        o.d
    }
    /// d3.geoGraticule10: lines every 10°, up to 80° north and south, every 90° up to the poles.
    pub fn graticule(&self) -> String {
        let mut o = Path::default();
        let mut run = |from: i32, to: i32, at: &dyn Fn(f64) -> Pt| {
            for i in from..=to {
                let (lon, lat) = at(i as f64 * 2.5);
                let q = self.at(lon, lat);
                if i == from { o.go(q.0, q.1) } else { o.to(q.0, q.1) }
            }
        };
        for lon in (-180..180).step_by(10) {
            let end = if lon % 90 == 0 { 36 } else { 32 };
            run(-end, end, &|v| (lon as f64, v));
        }
        for lat in (-80..=80).step_by(10) {
            run(-72, 72, &|v| (v, lat as f64));
        }
        o.d
    }
    /// Path of a country.
    pub fn land(&self, polys: &[Vec<Vec<Pt>>]) -> String {
        let mut o = Path::default();
        for r in polys.iter().flatten().flat_map(|r| split_ring(r)) {
            self.ring(&mut o, &r);
        }
        o.d
    }
    /// Path of open lines, cut where they cross the 180° meridian.
    pub fn lines(&self, l: &[Vec<Pt>]) -> String {
        let mut o = Path::default();
        for a in l {
            let mut last: Option<Pt> = None;
            for &b in a {
                let q = self.at(b.0, b.1);
                match last {
                    Some(a) if (a.0 - b.0).abs() <= 180.0 => {
                        self.resample(&mut |x, y| o.to(x, y), Dot::new(self, a), Dot::new(self, b), 16);
                        o.to(q.0, q.1)
                    }
                    _ => o.go(q.0, q.1),
                }
                last = Some(b);
            }
        }
        o.d
    }
    fn ring(&self, o: &mut Path, r: &[Pt]) {
        let Some(&first) = r.first() else { return };
        let start = Dot::new(self, first);
        let mut a = start;
        o.go(a.x, a.y);
        for &p in &r[1..] {
            let b = Dot::new(self, p);
            self.resample(&mut |x, y| o.to(x, y), a, b, 16);
            o.to(b.x, b.y);
            a = b;
        }
        self.resample(&mut |x, y| o.to(x, y), a, start, 16);
        o.close();
    }
    /// d3's adaptive sampling: points along the great circle until the drawn line is within 0.7 px of it.
    fn resample(&self, out: &mut dyn FnMut(f64, f64), p: Dot, q: Dot, depth: u32) {
        const D2: f64 = 0.5;
        let (dx, dy) = (q.x - p.x, q.y - p.y);
        let d2 = dx * dx + dy * dy;
        if d2 <= 4.0 * D2 || depth == 0 {
            return;
        }
        let v = [p.v[0] + q.v[0], p.v[1] + q.v[1], p.v[2] + q.v[2]];
        let m = (v[0] * v[0] + v[1] * v[1] + v[2] * v[2]).sqrt();
        let v = v.map(|x| x / m);
        let phi = v[2].clamp(-1.0, 1.0).asin();
        let l = if (v[2].abs() - 1.0).abs() < 1e-6 || (p.l - q.l).abs() < 1e-6 { (p.l + q.l) / 2.0 } else { v[1].atan2(v[0]) };
        let (x, y) = self.rad(l, phi);
        let (ex, ey) = (x - p.x, y - p.y);
        let dz = dy * ex - dx * ey;
        let cos: f64 = (0..3).map(|i| p.v[i] * q.v[i]).sum();
        if dz * dz / d2 > D2 || ((dx * ex + dy * ey) / d2 - 0.5).abs() > 0.3 || cos < 30f64.to_radians().cos() {
            let mid = Dot { x, y, l, v };
            self.resample(out, p, mid, depth - 1);
            out(x, y);
            self.resample(out, mid, q, depth - 1);
        }
    }
}
/// A point on the map, its longitude and its place on the unit sphere.
#[derive(Clone, Copy)]
struct Dot {
    x: f64,
    y: f64,
    l: f64,
    v: [f64; 3],
}
impl Dot {
    fn new(p: &Projection, (lon, lat): Pt) -> Dot {
        let (l, phi) = (lon.to_radians(), lat.to_radians());
        let (x, y) = p.rad(l, phi);
        Dot { x, y, l, v: [l.cos() * phi.cos(), l.sin() * phi.cos(), phi.sin()] }
    }
}

/// A ring cut along the 180° meridian: closed pieces (last point not repeated) between -180° and 180°.
/// A ring around a pole is led along the edge of the map to the pole and back.
fn split_ring(r: &[Pt]) -> Vec<Vec<Pt>> {
    let mut l = r.to_vec();
    if l.len() > 1 && l.first() == l.last() {
        l.pop();
    }
    if l.len() < 3 {
        return vec![];
    }
    // neighbours never more than half a turn apart
    let first = l[0].0;
    for i in 1..l.len() {
        let prev = l[i - 1].0;
        l[i].0 = prev + turn(l[i].0 - prev);
    }
    let end = l[l.len() - 1].0;
    let around = end + turn(first - end) - first;
    if around.abs() > 180.0 {
        l = around_pole(l, around.signum() * 360.0);
    }
    let (lo, hi) = l.iter().fold((f64::INFINITY, f64::NEG_INFINITY), |m, p| (m.0.min(p.0), m.1.max(p.0)));
    if lo >= -180.0 && hi <= 180.0 {
        return vec![l];
    }
    let (a, b) = (((lo + 180.0) / 360.0).floor() as i32, ((hi + 180.0) / 360.0).floor() as i32);
    (a..=b)
        .filter_map(|k| {
            let s = 360.0 * k as f64;
            let p = cut(&cut(&l, s - 180.0, 1.0), s + 180.0, -1.0);
            let w = p.iter().fold((f64::INFINITY, f64::NEG_INFINITY), |m, p| (m.0.min(p.0), m.1.max(p.0)));
            (p.len() > 2 && w.1 - w.0 > 1e-9).then(|| p.into_iter().map(|p| (p.0 - s, p.1)).collect())
        })
        .collect()
}
fn turn(d: f64) -> f64 {
    d - 360.0 * (d / 360.0).round()
}
/// Starts the ring where it crosses 180° and closes it over the pole nearer to it.
fn around_pole(l: Vec<Pt>, full: f64) -> Vec<Pt> {
    let n = l.len();
    let pole = if l.iter().map(|p| p.1).sum::<f64>() < 0.0 { -90.0 } else { 90.0 };
    let at = |i: usize| if i < n { l[i] } else { (l[i - n].0 + full, l[i - n].1) };
    let seam = |x: f64| ((x + 180.0) / 360.0).floor();
    let i = (0..n).find(|&i| seam(at(i).0) != seam(at(i + 1).0)).unwrap_or(0);
    let (a, b) = (at(i), at(i + 1));
    let x = 360.0 * seam(a.0).max(seam(b.0)) - 180.0;
    let lat = if a.0 == b.0 { a.1 } else { a.1 + (b.1 - a.1) * (x - a.0) / (b.0 - a.0) };
    let mut o = vec![(x, lat)];
    o.extend((i + 1..=i + n).map(at));
    o.extend([(x + full, lat), (x + full, pole), (x + full / 2.0, pole), (x, pole)]);
    o.dedup();
    o
}
/// Part of a closed ring on one side of a meridian (Sutherland-Hodgman); `side` 1: east of it.
fn cut(l: &[Pt], x: f64, side: f64) -> Vec<Pt> {
    let mut o = Vec::with_capacity(l.len() + 4);
    for (i, &b) in l.iter().enumerate() {
        let a = l[(i + l.len() - 1) % l.len()];
        let (ia, ib) = ((a.0 - x) * side >= 0.0, (b.0 - x) * side >= 0.0);
        if ia != ib {
            o.push((x, a.1 + (b.1 - a.1) * (x - a.0) / (b.0 - a.0)));
        }
        if ib {
            o.push(b);
        }
    }
    o.dedup();
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;

    fn near(a: Pt, b: Pt, e: f64) {
        assert!((a.0 - b.0).abs() < e && (a.1 - b.1).abs() < e, "{a:?} != {b:?}");
    }
    /// Points of a path's subpaths.
    fn points(d: &str) -> Vec<Vec<Pt>> {
        d.split('M').skip(1).map(|s| s.trim_end_matches('Z').split('L').map(|p| p.split_once(',').map(|(x, y)| (x.parse().unwrap(), y.parse().unwrap())).unwrap()).collect()).collect()
    }
    fn size(d: &str) -> f64 {
        points(d).iter().map(|r| (0..r.len()).map(|i| (r[i], r[(i + 1) % r.len()])).map(|(a, b)| a.0 * b.1 - a.1 * b.0).sum::<f64>() / 2.0).sum::<f64>().abs()
    }
    fn length(d: &str) -> f64 {
        points(d).iter().map(|r| r.windows(2).map(|w| (w[0].0 - w[1].0).hypot(w[0].1 - w[1].1)).sum::<f64>()).sum()
    }
    fn atlas() -> Atlas {
        let s = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../static/vendor/countries-110m.json")).unwrap();
        parse_atlas(&serde_json::from_str(&s).unwrap()).unwrap()
    }
    #[test]
    fn topojson_arcs() {
        // two squares that share the arc 0
        let w = json!({ "type": "Topology", "transform": { "scale": [2, 0.5], "translate": [10, 20] },
            "arcs": [[[1, 0], [0, 2]], [[1, 2], [-1, 0], [0, -2], [1, 0]], [[1, 0], [1, 0], [0, 2], [-1, 0]]],
            "objects": { "countries": { "geometries": [
                { "type": "Polygon", "id": "1", "properties": { "name": "A" }, "arcs": [[0, 1]] },
                { "type": "MultiPolygon", "properties": { "name": "B" }, "arcs": [[[2, -1]]] } ] } } });
        let a = parse_atlas(&w).unwrap();
        assert_eq!(a.lands[0].polys, [[[(12., 20.), (12., 21.), (10., 21.), (10., 20.), (12., 20.)]]]);
        assert_eq!(a.lands[1].polys, [[[(12., 20.), (14., 20.), (14., 21.), (12., 21.), (12., 20.)]]]);
        assert_eq!((a.lands[0].id.as_str(), a.lands[1].id.as_str(), a.lands[1].name.as_str()), ("1", "", "B"));
        assert_eq!(a.borders, [[(12., 20.), (12., 21.)]]);
        assert!(parse_atlas(&json!({ "arcs": [], "objects": { "countries": { "geometries": [{ "type": "Polygon", "arcs": [[7]] }] } } })).is_none());
    }
    #[test]
    fn projection_as_d3_and_back() {
        let p = Projection::fit(800., 400.);
        assert!((p.k - 140.6083625091857).abs() < 1e-9);
        near(p.at(28.98, 41.01), (456.86538671891634, 98.2758995615533), 1e-9);
        near(p.at(179., -85.), (639.2838127111911, 395.7188364818704), 1e-9);
        for q in [(0., 0.), (-122.4, 37.8), (179., -85.), (-179.9, 89.), (12., -60.)] {
            let (x, y) = p.at(q.0, q.1);
            near(p.invert(x, y).unwrap(), q, 1e-6);
        }
        assert!(p.invert(2., 2.).is_none());
    }
    #[test]
    fn countries_as_d3() {
        let (a, p) = (atlas(), Projection::fit(800., 400.));
        assert_eq!(a.lands.len(), 177);
        // area of the drawn shape, left, right
        for (name, area, l, r) in [
            ("Russia", 11192.4, 97.33, 708.05),
            ("Antarctica", 13329.1, 156.84, 671.03),
            ("Fiji", 8.568, 20.00, 780.00),
            ("Canada", 6535.5, 153.86, 313.88),
            ("United States of America", 5125.0, 66.34, 270.98),
            ("South Africa", 575.46, 433.58, 467.78),
            ("Turkey", 406.82, 451.05, 489.30),
        ] {
            let d = p.land(&a.lands.iter().find(|c| c.name == name).unwrap().polys);
            let x = points(&d).concat().iter().fold((f64::INFINITY, f64::NEG_INFINITY), |m, q| (m.0.min(q.0), m.1.max(q.0)));
            assert!((size(&d) - area).abs() < area * 0.002 && (x.0 - l).abs() < 0.05 && (x.1 - r).abs() < 0.05, "{name}: {} {x:?}", size(&d));
        }
        let all: f64 = a.lands.iter().map(|c| size(&p.land(&c.polys))).sum();
        assert!((all - 83499.9).abs() < 80.0, "{all}");
        let b = length(&p.lines(&a.borders));
        assert!((b - 4388.77).abs() < 5.0, "{b}");
    }
    #[test]
    fn globe_as_d3() {
        let p = Projection::fit(800., 400.);
        assert!((size(&p.sphere()) - 271954.2).abs() < 100.0, "{}", size(&p.sphere()));
        let g = length(&p.graticule());
        assert!((g - 26521.76).abs() < 10.0, "{g}");
    }
}
