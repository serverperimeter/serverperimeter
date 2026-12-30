//! Histogram of response times (buckets on a log scale) with p50 / p95 / p99 marks.
use super::common::{empty_state, tips};
use super::{axis, color, half_pixel, Band, Linear, Side};
use crate::prelude::*;
use std::fmt::Write;

struct Bucket {
    lo: f64,
    hi: f64,
    n: f64,
}
/// Place of `v` as (bucket, share of its width): inside a bucket on the log scale.
fn place(l: &[Bucket], v: f64) -> (usize, f64) {
    let i = l.iter().position(|b| v >= b.lo && v < b.hi).unwrap_or(if v < l[0].lo { 0 } else { l.len() - 1 });
    let lo = l[i].lo.max(0.5);
    let hi = l[i].hi.max(lo + 1.0);
    (i, ((v.max(lo).ln() - lo.ln()) / (hi.ln() - lo.ln())).clamp(0.0, 1.0))
}

pub fn draw_latency(el: &HtmlElement, d: &Value) {
    let w = el.client_width() as f64;
    if w == 0.0 {
        return;
    }
    let l: Vec<Bucket> = d.g("buckets").arr().iter().map(|b| Bucket { lo: b.g("lo").f(), hi: b.g("hi").f(), n: b.g("n").f() }).collect();
    let total: f64 = l.iter().map(|b| b.n).sum();
    if total == 0.0 {
        return empty_state(el, &t("dash.chart.no_latency"));
    }
    const H: f64 = 230.0;
    let (top, right, bottom, left) = (26.0, w - 10.0, H - 28.0, 40.0);
    let x = Band::new(l.len(), (left, right), 0.12, 0.0);
    let y = Linear::new((0.0, l.iter().map(|b| b.n).fold(0.0, f64::max)), (bottom, top)).nice(4);
    let marks = y.ticks(4);
    let mut s = format!("<svg width=\"{w}\" height=\"{H}\" class=\"latency\"><g class=\"grid\">");
    for v in &marks {
        let _ = write!(s, "<line x1=\"{left}\" x2=\"{right}\" y1=\"{0}\" y2=\"{0}\"></line>", y.at(*v));
    }
    let left_ticks: Vec<_> = marks.iter().map(|v| (y.at(*v), if *v >= 1000.0 { format!("{}k", (v / 1000.0).round()) } else { v.to_string() })).collect();
    let _ = write!(s, "</g><g class=\"ax\" transform=\"translate({left},0)\">{}</g>", axis(Side::Left, &left_ticks, y.r, 6.0));
    let every = l.len().div_ceil((((w - left) / 46.0) as usize).max(4));
    let short = |v: f64| if v >= 1000.0 { fmt1(v / 1000.0) + "s" } else { v.round().to_string() };
    let low: Vec<_> = l.iter().enumerate().step_by(every).map(|(i, b)| (x.at(i) + x.width / 2.0 - half_pixel(), short(b.lo))).collect();
    let _ = write!(s, "<g class=\"ax\" transform=\"translate(0,{bottom})\">{}</g>", axis(Side::Bottom, &low, (left, right), 6.0));
    let _ = write!(s, "<text class=\"ax-unit\" x=\"{right}\" y=\"{}\" text-anchor=\"end\">ms</text><g>", H - 2.0);
    let (slow, late, fine) = (color("e5"), color("s4"), color("acc"));
    for (i, b) in l.iter().enumerate() {
        let _ = write!(
            s,
            "<rect data-i=\"{i}\" x=\"{}\" width=\"{}\" y=\"{}\" height=\"{}\" fill=\"{}\" fill-opacity=\"0.75\"></rect>",
            x.at(i),
            x.width,
            y.at(b.n),
            bottom - y.at(b.n),
            if b.lo >= 3000.0 {
                &slow
            } else if b.lo >= 1000.0 {
                &late
            } else {
                &fine
            }
        );
    }
    s += "</g><g>";
    let mut last = -100.0;
    for (k, c) in [("p50", "fg2"), ("p95", "chal"), ("p99", "deny")] {
        let Some(v) = d.g(k).n() else { continue };
        let (i, f) = place(&l, v);
        let (px, c) = (x.at(i) + f * x.width, color(c));
        let _ = write!(
            s,
            "<line x1=\"{px}\" x2=\"{px}\" y1=\"{}\" y2=\"{bottom}\" stroke=\"{c}\" stroke-dasharray=\"3 3\"></line><text x=\"{}\" y=\"{}\" fill=\"{c}\" class=\"pmark\">{k} {}</text>",
            top - 4.0,
            px + 3.0,
            if px - last < 70.0 { 22 } else { 12 },
            esc(msf(v))
        );
        last = px;
    }
    el.html(&(s + "</g></svg>"));
    tips(&el.must("svg"), move |i| {
        let b = l.get(i)?;
        Some(format!(
            "<div class=\"tt-h\">{} – {}</div><div class=\"tt-row\">{}<b>{}</b></div><div class=\"tt-row\">{}<b>{}</b></div>",
            esc(msf(b.lo)),
            esc(msf(b.hi)),
            t("dash.w.requests"),
            fmt(b.n),
            t("dash.w.share"),
            pct(100.0 * b.n / total)
        ))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn marks_inside_buckets() {
        let l: Vec<Bucket> = [(0.0, 10.0), (10.0, 100.0), (100.0, 1000.0)].map(|b| Bucket { lo: b.0, hi: b.1, n: 1.0 }).into();
        let p = place(&l, 31.622776601683793);
        assert!(p.0 == 1 && (p.1 - 0.5).abs() < 1e-9);
        assert_eq!(place(&l, 0.0), (0, 0.0));
        assert_eq!(place(&l, 5000.0), (2, 1.0));
    }
}
