//! Hour × day heat map (dow: 0 = Monday … 6 = Sunday, server time).
use super::common::{empty_state, tips};
use super::{color, mix};
use crate::prelude::*;
use std::fmt::Write;

fn names(kind: &str) -> Vec<String> {
    // 2024-01-01 was a Monday
    (0..7).map(|i| date_fmt(1_704_067_200.0 + 86_400.0 * i as f64, &[("weekday", kind), ("timeZone", "UTC")])).collect()
}
/// Long names of the days, Monday first (heatmap.js DAYS)
pub fn day_names() -> Vec<String> {
    names("long")
}

/// `metric`: "n", "blocked" or "rate"
pub fn draw_heatmap(el: &HtmlElement, cells: &Value, metric: &str) {
    let w = el.client_width() as f64;
    if w == 0.0 {
        return;
    }
    let mut grid = [(0.0, 0.0); 7 * 24];
    for c in cells.arr() {
        if let Some(g) = grid.get_mut((c.g("dow").i() * 24 + c.g("hour").i()) as usize) {
            *g = (c.g("n").f(), c.g("blocked").f());
        }
    }
    let val = |(n, blocked): (f64, f64)| match metric {
        "n" => n,
        "blocked" => blocked,
        _ if n > 0.0 => 100.0 * blocked / n,
        _ => 0.0,
    };
    if grid.iter().all(|g| g.0 == 0.0) {
        return empty_state(el, &t("dash.chart.heat_empty"));
    }
    let max = grid.iter().map(|g| val(*g)).fold(0.0, f64::max);
    let (top, left) = (18.0, 34.0);
    let cw = (w - left - 4.0) / 24.0;
    let ch = (cw * 0.8).clamp(18.0, 30.0);
    let (cold, hot) = (color("bg3"), color(if metric == "n" { "acc" } else { "deny" }));
    let mut s = format!("<svg width=\"{w}\" height=\"{}\" class=\"heatmap\"><g>", top + ch * 7.0 + 4.0);
    for h in (0..24).step_by(3) {
        let _ = write!(s, "<text class=\"hm-l\" x=\"{}\" y=\"12\">{h:02}</text>", left + h as f64 * cw + 2.0);
    }
    s += "</g><g>";
    for (i, d) in names("short").iter().enumerate() {
        let _ = write!(s, "<text class=\"hm-l\" x=\"0\" y=\"{}\">{}</text>", top + i as f64 * ch + ch / 2.0 + 4.0, esc(d));
    }
    s += "</g><g>";
    let now = tz_parts(now(), Some(&server_tz())); // the server groups by its own clock
    let cur = (now.dow * 24 + now.h) as usize;
    for (i, g) in grid.iter().enumerate() {
        let v = val(*g);
        let _ = write!(
            s,
            "<rect data-i=\"{i}\" x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"2\" fill=\"{}\"{}></rect>",
            left + (i % 24) as f64 * cw + 1.0,
            top + (i / 24) as f64 * ch + 1.0,
            (cw - 2.0).max(1.0),
            (ch - 2.0).max(1.0),
            if v > 0.0 { mix(&cold, &hot, v / max) } else { cold.clone() },
            if i == cur { " class=\"hm-now\"" } else { "" }
        );
    }
    el.html(&(s + "</g></svg>"));
    let days = day_names();
    tips(&el.must("svg"), move |i| {
        let ((n, blocked), h) = (*grid.get(i)?, i % 24);
        Some(format!(
            "<div class=\"tt-h\">{} {h:02}:00–{:02}:00</div><div class=\"tt-row\">{}<b>{}</b></div><div class=\"tt-row\">{}<b class=\"c-deny\">{}</b></div><div class=\"tt-row\">{}<b>{}</b></div>",
            esc(&days[i / 24]),
            (h + 1) % 24,
            t("dash.w.requests"),
            fmt(n),
            t("dash.w.blocked"),
            fmt(blocked),
            t("dash.chart.blocked_share"),
            pct(if n > 0.0 { 100.0 * blocked / n } else { 0.0 })
        ))
    });
}
