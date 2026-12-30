//! Countries as path data on the 2048×1024 picture that is wrapped around the globe (x = longitude, y = latitude).
//! Outlines may cross the 180th meridian or go around a pole; the flat picture needs them unrolled.
use crate::viz::Land;
use std::collections::HashMap;
use std::fmt::Write;

pub const W: f64 = 2048.0;
pub const H: f64 = 1024.0;

/// Code of a country of the map file: by its number, Kosovo (which has none) by name.
pub fn code(id: &str, name: &str) -> Option<&'static str> {
    if id.is_empty() || !id.bytes().all(|c| c.is_ascii_digit()) {
        return (id == "Kosovo" || name == "Kosovo").then_some("XK");
    }
    include_str!("atlas_ids.txt").split_whitespace().find(|w| &w[2..] == id).map(|w| &w[..2])
}

fn xy(lon: f64, lat: f64) -> (f64, f64) {
    ((lon + 180.0) / 360.0 * W, (90.0 - lat) / 180.0 * H)
}
/// The short way round from one longitude to the next.
fn step(from: f64, to: f64) -> f64 {
    let d = to - from;
    if d > 180.0 {
        d - 360.0
    } else if d < -180.0 {
        d + 360.0
    } else {
        d
    }
}
/// Longitudes without jumps; a ring around a pole is closed along the edge of the picture.
fn unroll(ring: &[(f64, f64)]) -> Vec<(f64, f64)> {
    let Some(first) = ring.first() else { return vec![] };
    let mut out = vec![*first];
    let mut lon = first.0;
    for w in ring.windows(2) {
        lon += step(w[0].0, w[1].0);
        out.push((lon, w[1].1));
    }
    if (lon - first.0).abs() > 180.0 {
        let pole = if ring.iter().map(|p| p.1).sum::<f64>() < 0.0 { -90.0 } else { 90.0 };
        out.push((lon, pole));
        out.push((first.0, pole));
    }
    out
}
/// Path of one country.
pub fn shape(polys: &[Vec<Vec<(f64, f64)>>]) -> String {
    let mut s = String::new();
    for ring in polys.iter().flatten() {
        let pts = unroll(ring);
        let lo = pts.iter().map(|p| p.0).fold(f64::INFINITY, f64::min);
        let hi = pts.iter().map(|p| p.0).fold(f64::NEG_INFINITY, f64::max);
        for off in [-360.0, 0.0, 360.0] {
            if lo + off >= 180.0 || hi + off <= -180.0 {
                continue;
            }
            for (i, p) in pts.iter().enumerate() {
                let (x, y) = xy(p.0 + off, p.1);
                let _ = write!(s, "{}{x:.1} {y:.1}", if i == 0 { 'M' } else { 'L' });
            }
            s.push('Z');
        }
    }
    s
}
/// Path of the lines two countries share; coasts are left out.
pub fn borders(lands: &[Land]) -> String {
    type P = (i64, i64);
    let key = |p: &(f64, f64)| -> P { ((p.0 * 1e5).round() as i64, (p.1 * 1e5).round() as i64) };
    let edge = |a: P, b: P| if a < b { (a, b) } else { (b, a) };
    let mut first: HashMap<(P, P), usize> = HashMap::new();
    let mut s = String::new();
    for (i, l) in lands.iter().enumerate() {
        for ring in l.polys.iter().flatten() {
            let mut open = false;
            for w in ring.windows(2) {
                if *first.entry(edge(key(&w[0]), key(&w[1]))).or_insert(i) == i {
                    open = false;
                    continue;
                }
                let to = w[0].0 + step(w[0].0, w[1].0);
                let ((x0, y0), (x1, y1)) = (xy(w[0].0, w[0].1), xy(to, w[1].1));
                if !open {
                    let _ = write!(s, "M{x0:.1} {y0:.1}");
                }
                let _ = write!(s, "L{x1:.1} {y1:.1}");
                open = to == w[1].0;
                if !open {
                    // the other half on the opposite edge
                    let k = (w[1].0 - to) / 360.0 * W;
                    let _ = write!(s, "M{:.1} {y0:.1}L{:.1} {y1:.1}", x0 + k, x1 + k);
                }
            }
        }
    }
    s
}
/// Lines every 10 degrees, up to 80° north and south; every 90th meridian reaches the poles.
pub fn graticule() -> String {
    let mut s = String::new();
    for i in -18..=18 {
        let lat = if i % 9 == 0 { 90.0 } else { 80.0 };
        let ((x, y0), (_, y1)) = (xy(i as f64 * 10.0, lat), xy(i as f64 * 10.0, -lat));
        let _ = write!(s, "M{x:.1} {y0:.1}L{x:.1} {y1:.1}");
    }
    for i in -8..=8 {
        let y = xy(0.0, i as f64 * 10.0).1;
        let _ = write!(s, "M0 {y:.1}L{W} {y:.1}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn codes() {
        assert_eq!(code("792", "Turkey"), Some("TR"));
        assert_eq!(code("004", "Afghanistan"), Some("AF"));
        assert_eq!(code("", "Kosovo"), Some("XK"));
        assert_eq!(code("", "N. Cyprus"), None);
        assert_eq!(code("999", ""), None);
    }
    #[test]
    fn a_ring_over_the_date_line_is_drawn_on_both_edges() {
        let s = shape(&[vec![vec![(170.0, 0.0), (-170.0, 0.0), (-170.0, 10.0), (170.0, 0.0)]]]);
        assert_eq!(s.matches('Z').count(), 2);
        assert!(s.contains("M1991.1 512.0L2104.9 512.0"), "{s}");
        assert!(s.contains("M-56.9 512.0L56.9 512.0"), "{s}");
    }
    #[test]
    fn a_ring_around_the_pole_is_closed_below() {
        let ring: Vec<_> = (0..=36).map(|i| (if i <= 18 { i as f64 * 10.0 } else { i as f64 * 10.0 - 360.0 }, -70.0)).collect();
        let p = unroll(&ring);
        assert_eq!(&p[p.len() - 2..], &[(360.0, -90.0), (0.0, -90.0)]);
    }
    #[test]
    fn only_shared_lines_are_borders() {
        let land = |x: f64| Land { id: String::new(), name: String::new(), polys: vec![vec![vec![(x, 0.0), (x + 10.0, 0.0), (x + 10.0, 10.0), (x, 10.0), (x, 0.0)]]] };
        assert_eq!(borders(&[land(0.0), land(10.0)]), "M1080.9 455.1L1080.9 512.0");
        assert_eq!(borders(&[land(0.0)]), "");
    }
}
