//! Small SVG gauges as text: a ring (percent) and a sparkline.
use std::fmt::Write;

const A0: f64 = -220.0;
const A1: f64 = 40.0; // an arc of 260°

fn arc_path(c: (f64, f64), r: f64, d0: f64, d1: f64) -> String {
    let p = |d: f64| (c.0 + r * d.to_radians().cos(), c.1 + r * d.to_radians().sin());
    let ((x0, y0), (x1, y1)) = (p(d0), p(d1));
    format!("M{x0:.2},{y0:.2}A{r},{r} 0 {} 1 {x1:.2},{y1:.2}", (d1 - d0 > 180.0) as u8)
}
/// "bad", "warn" or ""; the JS defaults are 75 and 90.
pub fn level_of(pct: f64, warn: f64, bad: f64) -> &'static str {
    if pct >= bad {
        "bad"
    } else if pct >= warn {
        "warn"
    } else {
        ""
    }
}
/// `pct`: 0..100 or None; `label` is markup.
pub fn ring(pct: Option<f64>, size: f64, label: &str, warn: f64, bad: f64) -> String {
    let (r, cx, cy) = (size / 2.0 - 5.0, size / 2.0, size / 2.0 + 2.0);
    let v = pct.filter(|p| !p.is_nan()).map(|p| p.clamp(0.0, 100.0));
    let lvl = v.map_or("", |v| level_of(v, warn, bad));
    let val = v.filter(|v| *v > 0.0).map(|v| format!("<path class=\"val\" d=\"{}\"/>", arc_path((cx, cy), r, A0, (A0 + (A1 - A0) * v / 100.0).max(A0 + 0.5)))).unwrap_or_default();
    let text = v.map_or("—".into(), |v| format!("{}<tspan class=\"u\">%</tspan>", v.round()));
    let label = if label.is_empty() { String::new() } else { format!("<text class=\"lb\" x=\"{cx}\" y=\"{}\" text-anchor=\"middle\">{label}</text>", size - 1.0) };
    format!(
        "<svg class=\"ring {lvl}\" width=\"{size}\" height=\"{size}\" viewBox=\"0 0 {size} {size}\" aria-hidden=\"true\"><path class=\"trk\" d=\"{}\"/>{val}<text x=\"{cx}\" y=\"{}\" text-anchor=\"middle\">{text}</text>{label}</svg>",
        arc_path((cx, cy), r, A0, A1),
        cy + 4.0
    )
}
/// Not-a-number values are gaps. The JS defaults are 150 × 28, no maximum, no class.
pub fn sparkline(vals: &[f64], w: f64, h: f64, max: Option<f64>, cls: &str) -> String {
    let pts: Vec<(usize, f64)> = vals.iter().copied().enumerate().filter(|p| !p.1.is_nan()).collect();
    if pts.len() < 2 {
        return format!("<svg class=\"spk {cls}\" width=\"{w}\" height=\"{h}\" aria-hidden=\"true\"></svg>");
    }
    let mx = max.unwrap_or_else(|| pts.iter().map(|p| p.1).fold(1e-9, f64::max));
    let x = |i: usize| i as f64 / (vals.len() - 1) as f64 * (w - 2.0) + 1.0;
    let mut line = String::new();
    for (k, (i, v)) in pts.iter().enumerate() {
        let _ = write!(line, "{}{:.1},{:.1}", if k > 0 { 'L' } else { 'M' }, x(*i), h - 2.0 - v.min(mx) / mx * (h - 4.0));
    }
    format!(
        "<svg class=\"spk {cls}\" width=\"{w}\" height=\"{h}\" viewBox=\"0 0 {w} {h}\" preserveAspectRatio=\"none\" aria-hidden=\"true\"><path class=\"a\" d=\"{line}L{:.1},{b}L{:.1},{b}Z\"/><path class=\"l\" d=\"{line}\"/></svg>",
        x(pts[pts.len() - 1].0),
        x(pts[0].0),
        b = h - 1.0
    )
}
