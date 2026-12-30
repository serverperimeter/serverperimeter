//! d3-force: links, many bodies (Barnes-Hut), centre, collisions, pull to the centre; in two or three dimensions.
use std::f64::consts::PI;

#[derive(Clone, Copy, Debug, Default)]
pub struct Body {
    pub x: f64,
    pub y: f64,
    pub z: f64,
    pub vx: f64,
    pub vy: f64,
    pub vz: f64,
    pub r: f64,
    pub fixed: bool,
}
pub struct Force {
    pub bodies: Vec<Body>,
    /// source, target, length, strength (NaN: d3's own, 1 / the smaller number of links of the two)
    pub links: Vec<(usize, usize, f64, f64)>,
    pub charge: f64,
    pub center: (f64, f64, f64),
    /// pull towards the centre: strengths of forceX and forceY (forceZ: as X)
    pub gravity: (f64, f64),
    /// keeps the mean of all bodies on `center` (forceCenter)
    pub centered: bool,
    pub collide: bool,
    /// distance kept around every body when `collide`
    pub collide_pad: f64,
    /// bodies further away do not push (distanceMax)
    pub distance_max: f64,
    pub alpha: f64,
    pub alpha_target: f64,
    pub alpha_decay: f64,
    pub velocity_decay: f64,
    pub three_d: bool,
    tree: Tree,
    degree: Vec<f64>,
    seed: u32,
}
const ALPHA_MIN: f64 = 0.001;
const THETA2: f64 = 0.81;

impl Force {
    /// Bodies start on d3's sunflower spiral around 0, 0.
    pub fn new(n: usize) -> Self {
        let bodies = (0..n)
            .map(|i| {
                let (r, a) = (10.0 * (0.5 + i as f64).sqrt(), i as f64 * PI * (3.0 - 5f64.sqrt()));
                Body { x: r * a.cos(), y: r * a.sin(), ..Body::default() }
            })
            .collect();
        Force {
            bodies,
            links: vec![],
            charge: -30.0,
            center: (0.0, 0.0, 0.0),
            gravity: (0.0, 0.0),
            centered: true,
            collide: false,
            collide_pad: 0.0,
            distance_max: f64::INFINITY,
            alpha: 1.0,
            alpha_target: 0.0,
            alpha_decay: 1.0 - ALPHA_MIN.powf(1.0 / 300.0),
            velocity_decay: 0.4,
            three_d: false,
            tree: Tree::default(),
            degree: vec![],
            seed: 1,
        }
    }
    pub fn resting(&self) -> bool {
        self.alpha < ALPHA_MIN && self.alpha_target < ALPHA_MIN
    }
    /// Barnes-Hut, so thousands of bodies stay cheap. False once it came to rest (alpha < 0.001).
    pub fn tick(&mut self) -> bool {
        if self.resting() {
            return false;
        }
        if self.three_d && self.bodies.iter().all(|b| b.z == 0.0) {
            for (i, b) in self.bodies.iter_mut().enumerate() {
                b.z = 10.0 * (0.5 + i as f64).cbrt() * (i as f64 * PI * (3.0 - 5f64.sqrt())).cos();
            }
        }
        self.alpha += (self.alpha_target - self.alpha) * self.alpha_decay;
        self.pull_links();
        if self.charge != 0.0 {
            self.push_bodies();
        }
        if self.centered {
            self.recenter();
        }
        if self.collide {
            self.separate();
        }
        let (c, gx, gy) = (self.center, self.gravity.0 * self.alpha, self.gravity.1 * self.alpha);
        let keep = 1.0 - self.velocity_decay;
        for b in &mut self.bodies {
            b.vx += (c.0 - b.x) * gx;
            b.vy += (c.1 - b.y) * gy;
            if self.three_d {
                b.vz += (c.2 - b.z) * gx;
            }
            if b.fixed {
                (b.vx, b.vy, b.vz) = (0.0, 0.0, 0.0);
                continue;
            }
            b.vx *= keep;
            b.vy *= keep;
            b.vz *= keep;
            b.x += b.vx;
            b.y += b.vy;
            b.z += b.vz;
        }
        !self.resting()
    }
    /// Nearest body within `radius` (simulation.find).
    pub fn find(&self, x: f64, y: f64, radius: f64) -> Option<usize> {
        let d = |b: &Body| (b.x - x).powi(2) + (b.y - y).powi(2);
        self.bodies.iter().map(d).enumerate().filter(|p| p.1 < radius * radius).min_by(|a, b| a.1.total_cmp(&b.1)).map(|p| p.0)
    }
    fn pull_links(&mut self) {
        let n = self.bodies.len();
        self.degree.clear();
        self.degree.resize(n, 0.0);
        self.links.retain(|l| l.0 < n && l.1 < n);
        for l in &self.links {
            self.degree[l.0] += 1.0;
            self.degree[l.1] += 1.0;
        }
        for &(s, t, len, strength) in &self.links {
            let (a, b) = (self.bodies[s], self.bodies[t]);
            let (ca, cb) = (self.degree[s], self.degree[t]);
            let mut d = [b.x + b.vx - a.x - a.vx, b.y + b.vy - a.y - a.vy, 0.0];
            if self.three_d {
                d[2] = b.z + b.vz - a.z - a.vz;
            }
            jiggle(&mut d, self.three_d, &mut self.seed);
            let l = (d[0] * d[0] + d[1] * d[1] + d[2] * d[2]).sqrt();
            let k = (l - len) / l * self.alpha * if strength.is_nan() { 1.0 / ca.min(cb) } else { strength };
            let bias = ca / (ca + cb);
            let v = &mut self.bodies[t];
            v.vx -= d[0] * k * bias;
            v.vy -= d[1] * k * bias;
            v.vz -= d[2] * k * bias;
            let v = &mut self.bodies[s];
            v.vx += d[0] * k * (1.0 - bias);
            v.vy += d[1] * k * (1.0 - bias);
            v.vz += d[2] * k * (1.0 - bias);
        }
    }
    fn push_bodies(&mut self) {
        let three_d = self.three_d;
        self.tree.build(self.bodies.iter().map(|b| [b.x, b.y, if three_d { b.z } else { 0.0 }]), three_d);
        let (k, max2) = (self.charge * self.alpha, self.distance_max * self.distance_max);
        for (i, b) in self.bodies.iter_mut().enumerate() {
            let mut v = [0.0; 3];
            self.tree.push(0, self.tree.size, i, max2, &mut v, &mut self.seed);
            b.vx += v[0] * k;
            b.vy += v[1] * k;
            b.vz += v[2] * k;
        }
    }
    fn recenter(&mut self) {
        let n = self.bodies.len().max(1) as f64;
        let s = self.bodies.iter().fold((0.0, 0.0, 0.0), |s, b| (s.0 + b.x, s.1 + b.y, s.2 + b.z));
        let d = (s.0 / n - self.center.0, s.1 / n - self.center.1, s.2 / n - self.center.2);
        for b in self.bodies.iter_mut().filter(|b| !b.fixed) {
            b.x -= d.0;
            b.y -= d.1;
            if self.three_d {
                b.z -= d.2;
            }
        }
    }
    fn separate(&mut self) {
        let mut tree = std::mem::take(&mut self.tree);
        let three_d = self.three_d;
        tree.build(self.bodies.iter().map(|b| [b.x + b.vx, b.y + b.vy, if three_d { b.z + b.vz } else { 0.0 }]), three_d);
        tree.radii(&self.bodies, self.collide_pad);
        for i in 0..self.bodies.len() {
            let p = tree.pts[i];
            let at = [self.bodies[i].x + self.bodies[i].vx, self.bodies[i].y + self.bodies[i].vy, if three_d { self.bodies[i].z + self.bodies[i].vz } else { p[2] }];
            tree.hit(0, tree.origin, tree.size, i, at, self.bodies[i].r + self.collide_pad, &mut self.bodies, self.collide_pad, &mut self.seed);
        }
        self.tree = tree;
    }
}
/// Bodies on the same spot get a tiny push.
fn jiggle(d: &mut [f64; 3], three_d: bool, seed: &mut u32) {
    for v in d.iter_mut().take(if three_d { 3 } else { 2 }) {
        if *v == 0.0 {
            *seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            *v = (*seed as f64 / 4294967296.0 - 0.5) * 1e-6;
        }
    }
}

const NONE: u32 = u32::MAX;
#[derive(Clone, Copy)]
struct Cell {
    child: [u32; 8],
    /// First body of a leaf; `NONE` in a branch.
    body: u32,
    n: f64,
    at: [f64; 3],
    r: f64,
}
/// Quadtree (octree in 3D) over points; the cells are kept between ticks so that nothing is allocated again.
#[derive(Default)]
struct Tree {
    cells: Vec<Cell>,
    pts: Vec<[f64; 3]>,
    /// Next body on the same spot.
    next: Vec<u32>,
    origin: [f64; 3],
    size: f64,
    three_d: bool,
}
impl Tree {
    fn build(&mut self, pts: impl Iterator<Item = [f64; 3]>, three_d: bool) {
        self.three_d = three_d;
        self.pts.clear();
        self.pts.extend(pts);
        self.next.clear();
        self.next.resize(self.pts.len(), NONE);
        self.cells.clear();
        let (mut lo, mut hi) = ([f64::INFINITY; 3], [f64::NEG_INFINITY; 3]);
        for p in &self.pts {
            for k in 0..3 {
                lo[k] = lo[k].min(p[k]);
                hi[k] = hi[k].max(p[k]);
            }
        }
        self.origin = lo.map(f64::floor);
        self.size = 1.0;
        while self.size < 1e300 && (0..3).any(|k| hi[k] >= self.origin[k] + self.size) {
            self.size *= 2.0;
        }
        for i in 0..self.pts.len() {
            self.insert(i as u32);
        }
        // children always come after their parent
        for c in (0..self.cells.len()).rev() {
            let cell = self.cells[c];
            let (mut n, mut at) = (0.0, [0.0; 3]);
            let mut add = |m: f64, p: [f64; 3]| {
                n += m;
                (0..3).for_each(|k| at[k] += m * p[k]);
            };
            if cell.body != NONE {
                let mut b = cell.body;
                while b != NONE {
                    add(1.0, self.pts[b as usize]);
                    b = self.next[b as usize];
                }
            } else {
                for k in cell.child.into_iter().filter(|k| *k != NONE) {
                    let q = &self.cells[k as usize];
                    add(q.n, q.at);
                }
            }
            self.cells[c].n = n;
            self.cells[c].at = at.map(|v| v / n);
        }
    }
    fn leaf(&mut self, body: u32) -> u32 {
        self.cells.push(Cell { child: [NONE; 8], body, n: 0.0, at: [0.0; 3], r: 0.0 });
        self.cells.len() as u32 - 1
    }
    fn insert(&mut self, i: u32) {
        if self.cells.is_empty() {
            self.leaf(i);
            return;
        }
        let p = self.pts[i as usize];
        let (mut c, mut o, mut size, mut depth) = (0usize, self.origin, self.size, 0);
        loop {
            size /= 2.0;
            let mid = o.map(|v| v + size);
            let side = |p: [f64; 3]| (p[0] >= mid[0]) as usize | ((p[1] >= mid[1]) as usize) << 1 | ((p[2] >= mid[2]) as usize) << 2;
            let old = self.cells[c].body;
            if old != NONE {
                let q = self.pts[old as usize];
                if q == p || depth > 60 {
                    self.next[i as usize] = self.next[old as usize];
                    self.next[old as usize] = i;
                    return;
                }
                let k = self.leaf(old);
                self.cells[c].body = NONE;
                self.cells[c].child[side(q)] = k;
            }
            let s = side(p);
            let k = self.cells[c].child[s];
            if k == NONE {
                let k = self.leaf(i);
                self.cells[c].child[s] = k;
                return;
            }
            (0..3).for_each(|d| if s >> d & 1 == 1 { o[d] = mid[d] });
            c = k as usize;
            depth += 1;
        }
    }
    /// Sum of (distance / distance²) of all bodies to body `i`.
    fn push(&self, c: usize, size: f64, i: usize, max2: f64, v: &mut [f64; 3], seed: &mut u32) {
        let cell = &self.cells[c];
        let p = self.pts[i];
        let mut d = [cell.at[0] - p[0], cell.at[1] - p[1], cell.at[2] - p[2]];
        let len2 = |d: &[f64; 3]| d[0] * d[0] + d[1] * d[1] + d[2] * d[2];
        let near = |l: f64| if l < 1.0 { l.sqrt() } else { l };
        let mut l = len2(&d);
        let far = size * size / THETA2 < l;
        if !far && cell.body == NONE {
            for k in cell.child.into_iter().filter(|k| *k != NONE) {
                self.push(k as usize, size / 2.0, i, max2, v, seed);
            }
            return;
        }
        if l >= max2 {
            return;
        }
        let others = if far {
            cell.n
        } else {
            let mut n = 0.0;
            let mut b = cell.body;
            while b != NONE {
                n += (b as usize != i) as u8 as f64;
                b = self.next[b as usize];
            }
            n
        };
        if others > 0.0 {
            jiggle(&mut d, self.three_d, seed);
            l = near(len2(&d));
            (0..3).for_each(|k| v[k] += d[k] * others / l);
        }
    }
    fn radii(&mut self, bodies: &[Body], pad: f64) {
        for c in (0..self.cells.len()).rev() {
            let cell = self.cells[c];
            let mut r = 0f64;
            let mut b = cell.body;
            while b != NONE {
                r = r.max(bodies[b as usize].r + pad);
                b = self.next[b as usize];
            }
            for k in cell.child.into_iter().filter(|k| *k != NONE) {
                r = r.max(self.cells[k as usize].r);
            }
            self.cells[c].r = r;
        }
    }
    /// Pushes body `i` (expected at `at`, radius `ri`) and those after it apart where they overlap.
    #[allow(clippy::too_many_arguments)]
    fn hit(&self, c: usize, o: [f64; 3], size: f64, i: usize, at: [f64; 3], ri: f64, bodies: &mut [Body], pad: f64, seed: &mut u32) {
        let cell = &self.cells[c];
        let dims = if self.three_d { 3 } else { 2 };
        if cell.body == NONE {
            let r = ri + cell.r;
            if (0..dims).any(|k| o[k] > at[k] + r || o[k] + size < at[k] - r) {
                return;
            }
            let half = size / 2.0;
            for (s, k) in cell.child.into_iter().enumerate().filter(|x| x.1 != NONE) {
                let q = [0, 1, 2].map(|d| if s >> d & 1 == 1 { o[d] + half } else { o[d] });
                self.hit(k as usize, q, half, i, at, ri, bodies, pad, seed);
            }
            return;
        }
        let mut b = cell.body;
        while b != NONE {
            let j = b as usize;
            b = self.next[j];
            if j <= i {
                continue;
            }
            let q = bodies[j];
            let (rj, r) = (q.r + pad, ri + q.r + pad);
            let mut d = [at[0] - q.x - q.vx, at[1] - q.y - q.vy, if self.three_d { at[2] - q.z - q.vz } else { 0.0 }];
            if d[0] * d[0] + d[1] * d[1] + d[2] * d[2] >= r * r {
                continue;
            }
            jiggle(&mut d, self.three_d, seed);
            let l = (d[0] * d[0] + d[1] * d[1] + d[2] * d[2]).sqrt();
            let k = (r - l) / l;
            let share = rj * rj / (ri * ri + rj * rj);
            let a = &mut bodies[i];
            a.vx += d[0] * k * share;
            a.vy += d[1] * k * share;
            a.vz += d[2] * k * share;
            let a = &mut bodies[j];
            a.vx -= d[0] * k * (1.0 - share);
            a.vy -= d[1] * k * (1.0 - share);
            a.vz -= d[2] * k * (1.0 - share);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn moves_as_d3_force() {
        let mut f = Force::new(6);
        f.bodies.iter_mut().enumerate().for_each(|(i, b)| b.r = 3.0 + i as f64);
        f.links = [(0, 1), (1, 2), (2, 0), (3, 4)].map(|l| (l.0, l.1, 50.0, f64::NAN)).to_vec();
        (f.charge, f.center, f.gravity, f.collide) = (-60.0, (100.0, 80.0, 0.0), (0.05, 0.05), true);
        let near = |f: &Force, w: [(f64, f64); 6]| f.bodies.iter().zip(w).all(|(b, w)| (b.x - w.0).abs() + (b.y - w.1).abs() < 1e-5);
        f.tick();
        let one = [
            (113.60066679800192, 83.56847959805924),
            (80.99056831157239, 97.45159434262997),
            (97.47576102551139, 54.94977649351421),
            (115.72409148516897, 103.0903971637489),
            (69.08071650950438, 74.75245457039186),
            (122.8773202047921, 66.22695797716167),
        ];
        assert!(near(&f, one), "{:?}", f.bodies);
        (0..9).for_each(|_| assert!(f.tick()));
        let ten = [
            (124.97321519277118, 85.55316870657309),
            (73.37822160216975, 102.63376364616907),
            (86.14953423540435, 46.91742828893967),
            (101.02891572435001, 121.30818919954764),
            (64.00633834033262, 80.41154831268695),
            (150.22624539243031, 43.257629060987725),
        ];
        assert!(near(&f, ten), "{:?}", f.bodies);
        while f.tick() {}
        assert!((f.bodies[5].x - 154.64).abs() < 0.5 && (f.bodies[4].y - 106.19).abs() < 0.5, "{:?}", f.bodies);
    }
    #[test]
    fn same_spot_and_space() {
        let mut f = Force::new(400);
        f.three_d = true;
        f.bodies.iter_mut().take(5).for_each(|b| (b.x, b.y, b.z) = (1.0, 1.0, 1.0));
        f.bodies[9].fixed = true;
        let at = f.bodies[9].x;
        f.centered = false;
        (0..50).for_each(|_| {
            f.tick();
        });
        assert!(f.bodies.iter().all(|b| b.x.is_finite() && b.y.is_finite() && b.z.is_finite()));
        assert!((f.bodies[0].x - f.bodies[1].x).abs() > 1e-3 && f.bodies[9].x == at);
        assert!(f.bodies.iter().map(|b| b.z.abs()).fold(0.0, f64::max) > 20.0);
    }
}
