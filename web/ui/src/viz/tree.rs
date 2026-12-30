//! Layouts of trees: squarified treemap and partition, as d3-hierarchy.
use crate::json::Value;

#[derive(Clone, Copy, Debug, Default)]
pub struct Rect {
    pub x0: f64,
    pub y0: f64,
    pub x1: f64,
    pub y1: f64,
}
impl Rect {
    pub fn w(&self) -> f64 {
        self.x1 - self.x0
    }
    pub fn h(&self) -> f64 {
        self.y1 - self.y0
    }
    /// Smaller by these amounts; what would turn inside out becomes a line in the middle.
    fn shrink(self, l: f64, t: f64, r: f64, b: f64) -> Rect {
        let side = |a: f64, b: f64| if b < a { ((a + b) / 2.0, (a + b) / 2.0) } else { (a, b) };
        let ((x0, x1), (y0, y1)) = (side(self.x0 + l, self.x1 - r), side(self.y0 + t, self.y1 - b));
        Rect { x0, y0, x1, y1 }
    }
}
/// A tree for d3.partition / nested treemap. The value of a node counts together with those below it (d3 `.sum`).
#[derive(Clone, Debug, Default)]
pub struct Node {
    pub name: String,
    pub value: f64,
    pub data: Value,
    pub children: Vec<Node>,
}
/// Every node in depth-first order, children largest first; `parent` is an index into the same list, `node` the place
/// of the node in the depth-first order of the input.
pub struct Placed {
    pub node: usize,
    pub depth: usize,
    pub parent: Option<usize>,
    pub name: String,
    pub value: f64,
    pub data: Value,
    pub r: Rect,
}

/// The tree without places, and the children of every node.
fn flatten(root: &Node) -> (Vec<Placed>, Vec<Vec<usize>>) {
    fn count(n: &Node, sums: &mut Vec<(f64, usize)>) -> f64 {
        let at = sums.len();
        sums.push((0.0, 0));
        let v = if n.value.is_nan() { 0.0 } else { n.value } + n.children.iter().map(|c| count(c, sums)).sum::<f64>();
        sums[at] = (v, sums.len() - at);
        v
    }
    type Out = (Vec<Placed>, Vec<Vec<usize>>);
    fn walk(n: &Node, id: usize, depth: usize, parent: Option<usize>, sums: &[(f64, usize)], out: &mut Out) {
        let at = out.0.len();
        out.0.push(Placed { node: id, depth, parent, name: n.name.clone(), value: sums[id].0, data: n.data.clone(), r: Rect::default() });
        out.1.push(vec![]);
        if let Some(p) = parent {
            out.1[p].push(at);
        }
        let mut next = id + 1;
        let mut l: Vec<(usize, &Node)> = n
            .children
            .iter()
            .map(|c| {
                let i = next;
                next += sums[i].1;
                (i, c)
            })
            .collect();
        l.sort_by(|a, b| sums[b.0].0.total_cmp(&sums[a.0].0));
        for (i, c) in l {
            walk(c, i, depth + 1, Some(at), sums, out);
        }
    }
    let mut sums = vec![];
    count(root, &mut sums);
    let mut out = (vec![], vec![]);
    walk(root, 0, 0, None, &sums, &mut out);
    out
}

/// d3.partition().size([w, h]): every node with depth, parent index and place (x along w, y along h).
pub fn partition(root: &Node, w: f64, h: f64) -> Vec<Placed> {
    let (mut l, kids) = flatten(root);
    let dy = h / (l.iter().map(|p| p.depth).max().unwrap_or(0) + 1) as f64;
    l[0].r = Rect { x0: 0.0, y0: 0.0, x1: w, y1: dy };
    for i in 0..l.len() {
        let (r, y) = (l[i].r, dy * (l[i].depth + 1) as f64);
        let k = if l[i].value != 0.0 { r.w() / l[i].value } else { 0.0 };
        let mut x = r.x0;
        for &c in &kids[i] {
            let x0 = x;
            x += l[c].value * k;
            l[c].r = Rect { x0, y0: y, x1: x, y1: y + dy };
        }
    }
    l
}

/// Paddings of the children of a node: between them, around them, above them.
#[derive(Clone, Copy, Default)]
pub struct Pads {
    pub inner: f64,
    pub outer: f64,
    pub top: f64,
}
/// d3.treemap() on nested data, squarified; paddings: inner, outer, top.
pub fn treemap_tree(root: &Node, w: f64, h: f64, inner: f64, outer: f64, top: f64) -> Vec<Placed> {
    treemap_by(root, w, h, false, &|_| Pads { inner, outer, top })
}
/// The same with paddings by depth; `round`: whole pixels.
pub fn treemap_by(root: &Node, w: f64, h: f64, round: bool, pads: &dyn Fn(usize) -> Pads) -> Vec<Placed> {
    let (mut l, kids) = flatten(root);
    l[0].r = Rect { x0: 0.0, y0: 0.0, x1: w, y1: h };
    for i in 0..l.len() {
        let half = |d: usize| pads(d).inner / 2.0;
        let d = l[i].depth;
        let p = if d > 0 { half(d - 1) } else { 0.0 };
        let r = l[i].r.shrink(p, p, p, p);
        l[i].r = r;
        if !kids[i].is_empty() {
            let (o, q) = (pads(d), half(d));
            let r = r.shrink(o.outer - q, o.top - q, o.outer - q, o.outer - q);
            let v: Vec<f64> = kids[i].iter().map(|&c| l[c].value).collect();
            for (&c, r) in kids[i].iter().zip(squarify(&v, l[i].value, r)) {
                l[c].r = r;
            }
        }
    }
    if round {
        let f = |v: f64| (v + 0.5).floor();
        for p in &mut l {
            p.r = Rect { x0: f(p.r.x0), y0: f(p.r.y0), x1: f(p.r.x1), y1: f(p.r.y1) };
        }
    }
    l
}
/// Squarified treemap of the values (largest first), `pad` between cells. Rectangles come in the order of the values given.
pub fn treemap(v: &[f64], w: f64, h: f64, pad: f64) -> Vec<Rect> {
    let mut order: Vec<usize> = (0..v.len()).collect();
    order.sort_by(|a, b| v[*b].total_cmp(&v[*a]));
    let p = pad / 2.0;
    let sorted: Vec<f64> = order.iter().map(|&i| v[i]).collect();
    let cells = squarify(&sorted, v.iter().sum(), Rect { x0: 0.0, y0: 0.0, x1: w, y1: h }.shrink(-p, -p, -p, -p));
    let mut out = vec![Rect::default(); v.len()];
    for (i, r) in order.into_iter().zip(cells) {
        out[i] = r.shrink(p, p, p, p);
    }
    out
}

/// d3.treemapSquarify with the golden ratio.
fn squarify(v: &[f64], mut value: f64, r: Rect) -> Vec<Rect> {
    // JS Math.max: not a number wins
    let max = |a: f64, b: f64| if a.is_nan() || b.is_nan() { f64::NAN } else { a.max(b) };
    let ratio = (1.0 + 5f64.sqrt()) / 2.0;
    let mut out = Vec::with_capacity(v.len());
    let Rect { mut x0, mut y0, x1, y1 } = r;
    let mut i = 0;
    while i < v.len() {
        let (dx, dy) = (x1 - x0, y1 - y0);
        let from = i;
        let mut sum = v[i];
        i += 1;
        while sum == 0.0 && i < v.len() {
            sum = v[i];
            i += 1;
        }
        let (mut lo, mut hi) = (sum, sum);
        let alpha = max(dy / dx, dx / dy) / (value * ratio);
        let worst = |sum: f64, lo: f64, hi: f64| {
            let beta = sum * sum * alpha;
            max(hi / beta, beta / lo)
        };
        let mut best = worst(sum, lo, hi);
        while i < v.len() {
            let n = v[i];
            sum += n;
            (lo, hi) = (lo.min(n), hi.max(n));
            let now = worst(sum, lo, hi);
            if now > best {
                sum -= n;
                break;
            }
            best = now;
            i += 1;
        }
        let row = &v[from..i];
        if dx < dy {
            let end = if value != 0.0 { y0 + dy * sum / value } else { y1 };
            let k = if sum != 0.0 { dx / sum } else { 0.0 };
            let mut x = x0;
            for n in row {
                let a = x;
                x += n * k;
                out.push(Rect { x0: a, y0, x1: x, y1: end });
            }
            if value != 0.0 {
                y0 = end;
            }
        } else {
            let end = if value != 0.0 { x0 + dx * sum / value } else { x1 };
            let k = if sum != 0.0 { dy / sum } else { 0.0 };
            let mut y = y0;
            for n in row {
                let a = y;
                y += n * k;
                out.push(Rect { x0, y0: a, x1: end, y1: y });
            }
            if value != 0.0 {
                x0 = end;
            }
        }
        value -= sum;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn near(r: &Rect, w: [f64; 4]) -> bool {
        [r.x0, r.y0, r.x1, r.y1].iter().zip(w).all(|(a, b)| (a - b).abs() < 1e-6)
    }
    fn n(name: &str, value: f64, children: Vec<Node>) -> Node {
        Node { name: name.into(), value, data: Value::Null, children }
    }
    fn sample() -> Node {
        let c1 = n("c1", 0., vec![n("x", 3., vec![]), n("y", 1., vec![])]);
        n("r", 0., vec![n("a", 0., vec![n("a1", 5., vec![]), n("a2", 9., vec![])]), n("b", 20., vec![]), n("c", 0., vec![c1])])
    }
    fn check(l: &[Placed], want: &[(&str, usize, f64, [f64; 4])]) {
        assert_eq!(l.len(), want.len());
        for (p, w) in l.iter().zip(want) {
            assert!((p.name.as_str(), p.depth, p.value) == (w.0, w.1, w.2) && near(&p.r, w.3), "{} {} {} {:?}", p.name, p.depth, p.value, p.r);
        }
    }
    #[test]
    fn squarified_as_d3() {
        let want = [[0., 0., 299., 199.], [0., 201., 299., 400.], [301., 0., 471., 232.5], [473., 0., 600., 232.5], [301., 234.5, 539.8, 316.25], [301., 318.25, 539.8, 400.], [541.8, 234.5, 600., 400.]];
        let l = treemap(&[6., 6., 4., 3., 2., 2., 1.], 600., 400., 2.);
        assert!(l.iter().zip(want).all(|(a, b)| near(a, b)), "{l:?}");
        // the order of the input does not matter
        assert!(near(&treemap(&[1., 6., 6., 4., 3., 2., 2.], 600., 400., 2.)[0], want[6]));
        assert!(treemap(&[0., 0.], 10., 10., 0.).iter().all(|r| r.w() * r.h() == 0.0));
    }
    #[test]
    fn partition_as_d3() {
        let l = partition(&sample(), 10., 4.);
        let (a, b, c) = (5.263157894736842, 7.6315789473684195, 8.94736842105263);
        check(
            &l,
            &[
                ("r", 0, 38., [0., 0., 10., 1.]),
                ("b", 1, 20., [0., 1., a, 2.]),
                ("a", 1, 14., [a, 1., c, 2.]),
                ("a2", 2, 9., [a, 2., b, 3.]),
                ("a1", 2, 5., [b, 2., c, 3.]),
                ("c", 1, 4., [c, 1., 10., 2.]),
                ("c1", 2, 4., [c, 2., 10., 3.]),
                ("x", 3, 3., [c, 3., 9.736842105263156, 4.]),
                ("y", 3, 1., [9.736842105263156, 3., 10., 4.]),
            ],
        );
        assert_eq!(l.iter().map(|p| p.parent).collect::<Vec<_>>(), [None, Some(0), Some(0), Some(2), Some(2), Some(0), Some(5), Some(6), Some(6)]);
        assert_eq!(l.iter().map(|p| p.node).collect::<Vec<_>>(), [0, 4, 1, 3, 2, 5, 6, 7, 8]);
    }
    #[test]
    fn nested_treemap_as_d3() {
        check(
            &treemap_tree(&sample(), 300., 200., 1., 2., 14.),
            &[
                ("r", 0, 38., [0., 0., 300., 200.]),
                ("b", 1, 20., [2., 14., 157.31578947368422, 198.]),
                ("a", 1, 14., [158.31578947368422, 14., 298., 156.88888888888889]),
                ("a2", 2, 9., [160.31578947368422, 28., 296., 109.21428571428571]),
                ("a1", 2, 5., [160.31578947368422, 110.21428571428571, 296., 154.88888888888889]),
                ("c", 1, 4., [158.31578947368422, 157.88888888888889, 298., 198.]),
                ("c1", 2, 4., [160.31578947368422, 171.88888888888889, 296., 196.]),
                ("x", 3, 3., [162.31578947368422, 185.88888888888889, 260.82894736842104, 194.]),
                ("y", 3, 1., [261.82894736842104, 185.88888888888889, 294., 194.]),
            ],
        );
    }
}
