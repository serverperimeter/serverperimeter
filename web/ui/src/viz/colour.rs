//! Colours of the theme and mixing them.
use crate::dom::{root, window};
use std::cell::RefCell;
use std::collections::HashMap;

/// Any CSS colour of the theme (#rgb, #rrggbb, rgb(), rgba()) as r, g, b (0-255), a (0-1).
pub fn rgba(css: &str) -> (f64, f64, f64, f64) {
    let s = css.trim();
    if let Some(h) = s.strip_prefix('#') {
        let v: Vec<f64> = h.chars().filter_map(|c| c.to_digit(16)).map(f64::from).collect();
        let short = |i: usize| v[i] * 17.0;
        let long = |i: usize| v[2 * i] * 16.0 + v[2 * i + 1];
        return match v.len() {
            3 => (short(0), short(1), short(2), 1.0),
            4 => (short(0), short(1), short(2), short(3) / 255.0),
            6 => (long(0), long(1), long(2), 1.0),
            8 => (long(0), long(1), long(2), long(3) / 255.0),
            _ => (0.0, 0.0, 0.0, 1.0),
        };
    }
    if let Some((_, r)) = s.split_once('(').filter(|x| x.0.starts_with("rgb")) {
        let v: Vec<f64> = r
            .trim_end_matches(')')
            .split([',', ' ', '/'])
            .filter(|x| !x.is_empty())
            .enumerate()
            .filter_map(|(i, x)| match x.strip_suffix('%') {
                Some(p) => p.parse::<f64>().ok().map(|p| p / 100.0 * if i < 3 { 255.0 } else { 1.0 }),
                None => x.parse().ok(),
            })
            .collect();
        if v.len() >= 3 {
            return (v[0], v[1], v[2], v.get(3).copied().unwrap_or(1.0));
        }
    }
    match s {
        "white" => (255.0, 255.0, 255.0, 1.0),
        "transparent" => (0.0, 0.0, 0.0, 0.0),
        _ => (0.0, 0.0, 0.0, 1.0),
    }
}
fn css((r, g, b, a): (f64, f64, f64, f64)) -> String {
    let c = |v: f64| (v + 0.5).floor().clamp(0.0, 255.0) as u8;
    if a >= 1.0 { format!("rgb({}, {}, {})", c(r), c(g), c(b)) } else { format!("rgba({}, {}, {}, {})", c(r), c(g), c(b), a.max(0.0)) }
}
/// d3.interpolateRgb(a, b)(t) as "rgb(r, g, b)"
pub fn mix(a: &str, b: &str, t: f64) -> String {
    let (a, b) = (rgba(a), rgba(b));
    let m = |x: f64, y: f64| x + (y - x) * t;
    css((m(a.0, b.0), m(a.1, b.1), m(a.2, b.2), m(a.3, b.3)))
}
/// Same colour with another opacity.
pub fn fade(c: &str, alpha: f64) -> String {
    let (r, g, b, _) = rgba(c);
    css((r, g, b, alpha))
}
/// d3.schemeTableau10
pub const TABLEAU: [&str; 10] = ["#4e79a7", "#f28e2c", "#e15759", "#76b7b2", "#59a14f", "#edc949", "#af7aa1", "#ff9da7", "#9c755f", "#bab0ab"];

thread_local! {
    static THEME: RefCell<HashMap<String, String>> = RefCell::default();
}
/// Colours of the theme (charts/common.js `colors()`): bg bg2 bg3 bg4 line line2 fg fg2 mut dim acc deny chal e5 s4 s3 rl ok land sea.
pub fn color(name: &str) -> String {
    THEME.with_borrow_mut(|m| {
        if let Some(c) = m.get(name) {
            return c.clone();
        }
        let v = window().get_computed_style(&root()).ok().flatten().and_then(|s| s.get_property_value(&format!("--{name}")).ok()).unwrap_or_default().trim().to_string();
        m.insert(name.into(), v.clone());
        v
    })
}
pub fn status_color(name: &str) -> String {
    color(match name.as_bytes() {
        b"403" => "deny",
        [b'5', ..] => "e5",
        [b'4', ..] => "s4",
        [b'3', ..] => "s3",
        [b'2', ..] => "acc",
        _ => "mut",
    })
}
fn log_share(max: f64, v: f64) -> f64 {
    (v.max(1.0).ln() / max.max(2.0).ln()).clamp(0.0, 1.0)
}
/// trafficScale(max)(v): log scale from bg4 to acc
pub fn traffic_color(max: f64, v: f64) -> String {
    mix(&color("bg4"), &color("acc"), log_share(max, v))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn colours_as_d3() {
        assert_eq!(mix("#123", "rgb(200, 10, 3)", 0.33), "rgb(77, 26, 35)");
        assert_eq!(mix("#203040", "#5aa6d1", log_share(500.0, 37.0)), "rgb(66, 117, 148)");
        assert_eq!(fade("#5aa6d1", 0.5), "rgba(90, 166, 209, 0.5)");
        assert_eq!(rgba("rgb(10 20 30 / 50%)"), (10.0, 20.0, 30.0, 0.5));
    }
}
