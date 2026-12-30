//! Axes as d3-axis draws them.
use crate::dom::window;
use crate::util::esc;
use std::fmt::Write;

/// d3-axis moves everything by half a pixel on screens with a pixel ratio of 1.
pub fn half_pixel() -> f64 {
    if window().device_pixel_ratio() > 1.0 { 0.0 } else { 0.5 }
}
pub enum Side {
    Top,
    Bottom,
    Left,
}
/// Content of an axis group (class "domain", "tick", <line>, <text>); `ticks`: position and text.
/// The caller wraps it in `<g class="ax" transform="translate(…)">`; a class without a font size in the CSS needs d3's own
/// `font-size="10" font-family="sans-serif"` on that group. The domain line has no outer ticks (tickSizeOuter(0)).
pub fn axis(side: Side, ticks: &[(f64, String)], range: (f64, f64), tick_size: f64) -> String {
    axis_at(side, ticks, range, tick_size, half_pixel())
}
fn axis_at(side: Side, ticks: &[(f64, String)], (r0, r1): (f64, f64), size: f64, o: f64) -> String {
    let left = matches!(side, Side::Left);
    let k = if matches!(side, Side::Bottom) { 1.0 } else { -1.0 };
    let (anchor, dy, dir) = match side {
        Side::Top => ("middle", "0em", 'y'),
        Side::Bottom => ("middle", "0.71em", 'y'),
        Side::Left => ("end", "0.32em", 'x'),
    };
    let (r0, r1, end, text) = (r0 + o, r1 + o, k * size, k * (size.max(0.0) + 3.0));
    let line = if left { format!("M{o},{r0}V{r1}") } else { format!("M{r0},{o}H{r1}") };
    let mut s = format!("<g fill=\"none\" text-anchor=\"{anchor}\"><path class=\"domain\" stroke=\"currentColor\" d=\"{line}\"></path>");
    for (at, label) in ticks {
        let p = at + o;
        let (x, y) = if left { (0.0, p) } else { (p, 0.0) };
        let _ = write!(
            s,
            "<g class=\"tick\" opacity=\"1\" transform=\"translate({x},{y})\"><line stroke=\"currentColor\" {dir}2=\"{end}\"></line><text fill=\"currentColor\" {dir}=\"{text}\" dy=\"{dy}\">{label}</text></g>",
            label = esc(label)
        );
    }
    s + "</g>"
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bottom_and_left() {
        let s = axis_at(Side::Bottom, &[(10.0, "<a".into())], (0.0, 20.0), 6.0, 0.0);
        assert!(s.contains("d=\"M0,0H20\"") && s.contains("translate(10,0)") && s.contains("y2=\"6\"") && s.contains("y=\"9\" dy=\"0.71em\">&lt;a<"), "{s}");
        let s = axis_at(Side::Left, &[(10.0, "5".into())], (30.0, 0.0), 6.0, 0.5);
        assert!(s.contains("d=\"M0.5,30.5V0.5\"") && s.contains("translate(0,10.5)") && s.contains("x2=\"-6\"") && s.contains("x=\"-9\""), "{s}");
    }
}
