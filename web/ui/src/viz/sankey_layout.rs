//! d3-sankey 0.12 with sankeyJustify and six rounds of relaxation.
use super::path::Path;
use super::tree::Rect;

pub struct SankeyNode {
    pub r: Rect,
    pub value: f64,
    pub depth: usize,
}
pub struct SankeyLink {
    pub source: usize,
    pub target: usize,
    pub value: f64,
    pub width: f64,
    pub y0: f64,
    pub y1: f64,
    /// sankeyLinkHorizontal
    pub d: String,
}
struct Net<'a> {
    links: &'a [(usize, usize, f64)],
    /// Links leaving and entering every node, kept in vertical order.
    out: Vec<Vec<usize>>,
    into: Vec<Vec<usize>>,
    layer: Vec<usize>,
    y: Vec<(f64, f64)>,
    value: Vec<f64>,
    width: Vec<f64>,
    pad: f64,
    area: Rect,
}

/// Links are (source, target, value). Empty when the links form a circle (d3-sankey throws).
pub fn sankey(n: usize, links: &[(usize, usize, f64)], node_w: f64, node_pad: f64, area: Rect) -> (Vec<SankeyNode>, Vec<SankeyLink>) {
    let mut s = Net { links, out: vec![vec![]; n], into: vec![vec![]; n], layer: vec![0; n], y: vec![(0.0, 0.0); n], value: vec![0.0; n], width: vec![0.0; links.len()], pad: node_pad, area };
    for (i, l) in links.iter().enumerate() {
        s.out[l.0].push(i);
        s.into[l.1].push(i);
    }
    for i in 0..n {
        let sum = |l: &[usize]| l.iter().map(|&k| links[k].2).sum::<f64>();
        s.value[i] = sum(&s.out[i]).max(sum(&s.into[i]));
    }
    // depth: longest way from a node nothing flows into
    let mut depth = vec![0; n];
    let mut now: Vec<usize> = (0..n).collect();
    let mut x = 0;
    while !now.is_empty() {
        if x > n {
            return (vec![], vec![]);
        }
        let mut next = vec![false; n];
        for &i in &now {
            depth[i] = x;
            s.out[i].iter().for_each(|&k| next[links[k].1] = true);
        }
        now = (0..n).filter(|&i| next[i]).collect();
        x += 1;
    }
    let cols = depth.iter().max().map_or(0, |d| d + 1);
    if cols == 0 {
        return (vec![], vec![]);
    }
    let kx = if cols > 1 { (area.w() - node_w) / (cols - 1) as f64 } else { 0.0 };
    let mut columns = vec![vec![]; cols];
    for i in 0..n {
        s.layer[i] = if s.out[i].is_empty() { cols - 1 } else { depth[i] };
        columns[s.layer[i]].push(i);
    }
    columns.retain(|c| !c.is_empty());
    s.place(&mut columns);

    let mut ends = vec![(0.0, 0.0); links.len()];
    for i in 0..n {
        let (mut a, mut b) = (s.y[i].0, s.y[i].0);
        for &k in &s.out[i] {
            ends[k].0 = a + s.width[k] / 2.0;
            a += s.width[k];
        }
        for &k in &s.into[i] {
            ends[k].1 = b + s.width[k] / 2.0;
            b += s.width[k];
        }
    }
    let nodes: Vec<SankeyNode> = (0..n)
        .map(|i| {
            let x0 = area.x0 + s.layer[i] as f64 * kx;
            SankeyNode { r: Rect { x0, y0: s.y[i].0, x1: x0 + node_w, y1: s.y[i].1 }, value: s.value[i], depth: depth[i] }
        })
        .collect();
    let out = links
        .iter()
        .enumerate()
        .map(|(k, &(source, target, value))| {
            let (x0, x1, (y0, y1)) = (nodes[source].r.x1, nodes[target].r.x0, ends[k]);
            let (mut p, m) = (Path::default(), (x0 + x1) / 2.0);
            p.go(x0, y0);
            p.curve(m, y0, m, y1, x1, y1);
            SankeyLink { source, target, value, width: s.width[k], y0, y1, d: p.d }
        })
        .collect();
    (nodes, out)
}

impl Net<'_> {
    fn place(&mut self, columns: &mut [Vec<usize>]) {
        const ROUNDS: i32 = 6;
        let most = columns.iter().map(Vec::len).max().unwrap_or(1);
        if most > 1 {
            self.pad = self.pad.min(self.area.h() / (most - 1) as f64);
        }
        let ky = columns
            .iter()
            .map(|c| (self.area.h() - (c.len() - 1) as f64 * self.pad) / c.iter().map(|&i| self.value[i]).sum::<f64>())
            .filter(|k| !k.is_nan())
            .fold(f64::INFINITY, f64::min);
        for (w, l) in self.width.iter_mut().zip(self.links) {
            *w = l.2 * ky;
        }
        for c in columns.iter() {
            let mut y = self.area.y0;
            for &i in c {
                self.y[i] = (y, y + self.value[i] * ky);
                y = self.y[i].1 + self.pad;
            }
            let gap = (self.area.y1 - y + self.pad) / (c.len() + 1) as f64;
            for (k, &i) in c.iter().enumerate() {
                self.shift(i, gap * (k + 1) as f64);
            }
            for &i in c {
                self.sort_out(i);
                self.sort_into(i);
            }
        }
        for r in 0..ROUNDS {
            let alpha = 0.99f64.powi(r);
            let beta = (1.0 - alpha).max((r + 1) as f64 / ROUNDS as f64);
            for c in (0..columns.len() - 1).rev() {
                self.relax(&mut columns[c], alpha, beta, false);
            }
            for c in columns.iter_mut().skip(1) {
                self.relax(c, alpha, beta, true);
            }
        }
    }
    fn shift(&mut self, i: usize, d: f64) {
        self.y[i].0 += d;
        self.y[i].1 += d;
    }
    fn sort_out(&mut self, i: usize) {
        let (y, l) = (&self.y, self.links);
        self.out[i].sort_by(|&a, &b| y[l[a].1].0.total_cmp(&y[l[b].1].0).then(a.cmp(&b)));
    }
    fn sort_into(&mut self, i: usize) {
        let (y, l) = (&self.y, self.links);
        self.into[i].sort_by(|&a, &b| y[l[a].0].0.total_cmp(&y[l[b].0].0).then(a.cmp(&b)));
    }
    /// Moves every node of a column towards its neighbours on the left (`back`) or on the right.
    fn relax(&mut self, col: &mut [usize], alpha: f64, beta: f64, back: bool) {
        for &i in col.iter() {
            let (mut y, mut w) = (0.0, 0.0);
            for &k in if back { &self.into[i] } else { &self.out[i] } {
                let (a, b, value) = self.links[k];
                let v = value * (self.layer[b] as f64 - self.layer[a] as f64);
                y += if back { self.target_top(a, b) } else { self.source_top(a, b) } * v;
                w += v;
            }
            if w <= 0.0 {
                continue;
            }
            self.shift(i, (y / w - self.y[i].0) * alpha);
            for j in 0..self.into[i].len() {
                self.sort_out(self.links[self.into[i][j]].0);
            }
            for j in 0..self.out[i].len() {
                self.sort_into(self.links[self.out[i][j]].1);
            }
        }
        col.sort_by(|a, b| self.y[*a].0.total_cmp(&self.y[*b].0));
        self.untangle(col, beta);
    }
    fn untangle(&mut self, col: &[usize], alpha: f64) {
        let mid = col.len() / 2;
        let (top, end) = (self.y[col[mid]].0 - self.pad, self.y[col[mid]].1 + self.pad);
        self.push_up(&col[..mid], top, alpha);
        self.push_down(&col[mid + 1..], end, alpha);
        self.push_up(col, self.area.y1, alpha);
        self.push_down(col, self.area.y0, alpha);
    }
    fn push_down(&mut self, col: &[usize], mut y: f64, alpha: f64) {
        for &i in col {
            let d = (y - self.y[i].0) * alpha;
            if d > 1e-6 {
                self.shift(i, d);
            }
            y = self.y[i].1 + self.pad;
        }
    }
    fn push_up(&mut self, col: &[usize], mut y: f64, alpha: f64) {
        for &i in col.iter().rev() {
            let d = (self.y[i].1 - y) * alpha;
            if d > 1e-6 {
                self.shift(i, -d);
            }
            y = self.y[i].0 - self.pad;
        }
    }
    /// Top of node `b` that would make its link from `a` straight.
    fn target_top(&self, a: usize, b: usize) -> f64 {
        let mut y = self.y[a].0 - (self.out[a].len() as f64 - 1.0) * self.pad / 2.0;
        for &k in self.out[a].iter().take_while(|&&k| self.links[k].1 != b) {
            y += self.width[k] + self.pad;
        }
        for &k in self.into[b].iter().take_while(|&&k| self.links[k].0 != a) {
            y -= self.width[k];
        }
        y
    }
    fn source_top(&self, a: usize, b: usize) -> f64 {
        let mut y = self.y[b].0 - (self.into[b].len() as f64 - 1.0) * self.pad / 2.0;
        for &k in self.into[b].iter().take_while(|&&k| self.links[k].0 != a) {
            y += self.width[k] + self.pad;
        }
        for &k in self.out[a].iter().take_while(|&&k| self.links[k].1 != b) {
            y -= self.width[k];
        }
        y
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn as_d3_sankey() {
        let l = [(0, 3, 5.), (0, 4, 2.), (1, 3, 4.), (2, 4, 7.), (2, 5, 1.), (3, 6, 8.), (4, 6, 3.), (4, 7, 6.), (1, 7, 2.)];
        let (n, k) = sankey(8, &l, 10., 10., Rect { x0: 1., y0: 8., x1: 599., y1: 332. });
        let want = [
            (1., 8., 109.33333333333329, 7., 0),
            (1., 119.33333333333329, 206.19047619047615, 6., 0),
            (1., 216.19047619047615, 331.9999999999999, 8., 0),
            (295., 19.708750508557124, 149.9944647942715, 9., 1),
            (295., 160.37271376825316, 290.6584280539675, 9., 1),
            (589., 317.5238095238095, 332., 1., 1),
            (589., 11.335147735250132, 170.57324297334534, 11., 2),
            (589., 180.57324297334534, 296.38276678286917, 8., 2),
        ];
        for (a, w) in n.iter().zip(want) {
            assert!((a.r.x0 - w.0).abs() + (a.r.y0 - w.1).abs() + (a.r.y1 - w.2).abs() + (a.value - w.3).abs() < 1e-6 && a.depth == w.4, "{:?} {} {}", a.r, a.value, a.depth);
        }
        assert_eq!(k[0].d, "M11,44.19C153,44.19,153,55.899,295,55.899");
        assert!((k[8].width - 28.952380952380953).abs() < 1e-6 && (k[8].y1 - 195.04943344953583).abs() < 1e-6);
    }
    #[test]
    fn circles_and_nothing() {
        let r = Rect { x0: 0., y0: 0., x1: 10., y1: 10. };
        assert!(sankey(2, &[(0, 1, 1.), (1, 0, 1.)], 1., 1., r).0.is_empty());
        assert!(sankey(0, &[], 1., 1., r).0.is_empty());
    }
}
