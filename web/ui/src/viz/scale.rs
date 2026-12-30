//! Scales and round ticks, as d3-array, d3-scale and d3-time compute them.
use crate::util::{civil, days, tz_offset};

#[derive(Clone, Copy, Debug)]
pub struct Linear {
    pub d: (f64, f64),
    pub r: (f64, f64),
}
impl Linear {
    pub fn new(d: (f64, f64), r: (f64, f64)) -> Self {
        Linear { d, r }
    }
    /// d3 `.nice(count)`
    pub fn nice(self, count: usize) -> Self {
        let flip = self.d.1 < self.d.0;
        let (mut a, mut b) = if flip { (self.d.1, self.d.0) } else { self.d };
        let mut last = 0.0;
        for _ in 0..10 {
            let step = if a == b { 0.0 } else { tick_spec(a, b, count as f64).2 };
            if step == last && step != 0.0 {
                return Linear { d: if flip { (b, a) } else { (a, b) }, r: self.r };
            }
            if step > 0.0 {
                (a, b) = ((a / step).floor() * step, (b / step).ceil() * step);
            } else if step < 0.0 {
                (a, b) = ((a * step).ceil() / step, (b * step).floor() / step);
            } else {
                break;
            }
            last = step;
        }
        self
    }
    pub fn at(&self, v: f64) -> f64 {
        if self.d.1 == self.d.0 { self.r.0 } else { self.r.0 + (v - self.d.0) / (self.d.1 - self.d.0) * (self.r.1 - self.r.0) }
    }
    pub fn invert(&self, y: f64) -> f64 {
        Linear { d: self.r, r: self.d }.at(y)
    }
    pub fn ticks(&self, count: usize) -> Vec<f64> {
        let (a, b) = self.d;
        if count == 0 || !(b - a).is_finite() {
            return vec![];
        }
        if a == b {
            return vec![a];
        }
        let (i1, i2, inc) = tick_spec(a.min(b), a.max(b), count as f64);
        let mut l: Vec<f64> = (0..).map(|i| i1 + i as f64).take_while(|i| *i <= i2).map(|i| if inc < 0.0 { i / -inc } else { i * inc }).collect();
        if b < a {
            l.reverse();
        }
        l
    }
}

/// First and last multiple and the step between ticks; a negative step means "divide by it".
fn tick_spec(start: f64, stop: f64, count: f64) -> (f64, f64, f64) {
    let round = |v: f64| (v + 0.5).floor();
    let step = (stop - start) / count.max(0.0);
    let power = step.log10().floor();
    let error = step / 10f64.powf(power);
    let factor = if error >= 50f64.sqrt() {
        10.0
    } else if error >= 10f64.sqrt() {
        5.0
    } else if error >= 2f64.sqrt() {
        2.0
    } else {
        1.0
    };
    let (mut i1, mut i2, inc);
    if power < 0.0 {
        let k = 10f64.powf(-power) / factor;
        (i1, i2) = (round(start * k), round(stop * k));
        if i1 / k < start {
            i1 += 1.0
        }
        if i2 / k > stop {
            i2 -= 1.0
        }
        inc = -k;
    } else {
        inc = 10f64.powf(power) * factor;
        (i1, i2) = (round(start / inc), round(stop / inc));
        if i1 * inc < start {
            i1 += 1.0
        }
        if i2 * inc > stop {
            i2 -= 1.0
        }
    }
    if i2 < i1 && (0.5..2.0).contains(&count) {
        return tick_spec(start, stop, count * 2.0);
    }
    (i1, i2, inc)
}
fn tick_step(start: f64, stop: f64, count: f64) -> f64 {
    let s = tick_spec(start, stop, count).2;
    if s < 0.0 { -1.0 / s } else { s }
}

const DAY: f64 = 86400.0;
/// Seconds of the steps d3 chooses from: 4 of seconds, 4 of minutes, 4 of hours, 1 and 2 days, week, month, quarter, year.
const STEPS: [f64; 18] = [
    1.0, 5.0, 15.0, 30.0, 60.0, 300.0, 900.0, 1800.0, 3600.0, 10800.0, 21600.0, 43200.0, DAY, 2.0 * DAY, 7.0 * DAY, 30.0 * DAY, 90.0 * DAY, 365.0 * DAY,
];

/// Time scale ticks (epoch seconds) on round steps of the panel's zone, as d3.scaleTime().ticks(count).
pub fn time_ticks(from: f64, to: f64, count: usize) -> Vec<f64> {
    time_ticks_in(from, to, count, &|t| tz_offset(t, None))
}
/// `off`: seconds between the zone and UTC at a moment.
fn time_ticks_in(from: f64, to: f64, count: usize, off: &dyn Fn(f64) -> f64) -> Vec<f64> {
    let span = to - from;
    if count == 0 || !span.is_finite() || span < 0.0 {
        return vec![];
    }
    if span == 0.0 {
        return vec![from];
    }
    let target = span / count as f64;
    let mut i = STEPS.partition_point(|s| *s <= target);
    if i == 0 {
        let step = tick_step(from * 1000.0, to * 1000.0, count as f64).max(1.0) / 1000.0;
        let first = (from / step).ceil();
        return (0..).map(|k| (first + k as f64) * step).take_while(|t| *t <= to).collect();
    }
    let mut years = 1;
    if i == STEPS.len() {
        years = tick_step(from / STEPS[17], to / STEPS[17], count as f64).max(1.0) as i64;
        i = 17;
    } else if target / STEPS[i - 1] < STEPS[i] / target {
        i -= 1;
    }
    let step = STEPS[i];
    let mut out = vec![];
    if i < 8 {
        // up to half hours: zones differ from UTC by quarter hours, summer time by at least half an hour
        let o = off(from);
        let mut t = ((from + o) / step).ceil() * step - o;
        while t <= to {
            out.push(t);
            t += step;
        }
        return out;
    }
    if i < 12 {
        let o = off(from);
        let mut t = ((from + o) / 3600.0).ceil() * 3600.0 - o;
        while t <= to {
            if (t + off(t)).rem_euclid(DAY) % step == 0.0 {
                out.push(t);
            }
            t += 3600.0;
        }
        return out;
    }
    let at = |day: i64| {
        let wall = day as f64 * DAY;
        wall - off(wall - off(wall))
    };
    let mut put = |day: i64| {
        let t = at(day);
        if t >= from && t <= to {
            out.push(t);
        }
        t <= to
    };
    let first = civil(from + off(from));
    let day0 = days(first.y, first.mo, first.d);
    match i {
        12 | 13 => {
            let mut d = day0;
            while at(d) <= to {
                if i == 12 || civil(d as f64 * DAY).d % 2 == 1 {
                    put(d);
                }
                d += 1;
            }
        }
        14 => {
            let mut d = day0 - (first.dow + 1) % 7; // weeks start on Sunday, as d3's
            while put(d) {
                d += 7;
            }
        }
        15 | 16 => {
            let k = if i == 15 { 1 } else { 3 };
            let mut m = (first.y * 12 + first.mo - 1).div_euclid(k) * k;
            while put(days(m.div_euclid(12), m.rem_euclid(12) + 1, 1)) {
                m += k;
            }
        }
        _ => {
            let mut y = first.y.div_euclid(years) * years;
            while put(days(y, 1, 1)) {
                y += years;
            }
        }
    }
    out
}

/// d3.scaleBand: position and width of each of `n` bands.
#[derive(Clone, Copy, Debug)]
pub struct Band {
    pub start: f64,
    pub step: f64,
    pub width: f64,
}
impl Band {
    pub fn new(n: usize, r: (f64, f64), inner: f64, outer: f64) -> Self {
        let step = (r.1 - r.0) / (n as f64 - inner + outer * 2.0).max(1.0);
        Band { start: r.0 + (r.1 - r.0 - step * (n as f64 - inner)) * 0.5, step, width: step * (1.0 - inner) }
    }
    pub fn at(&self, i: usize) -> f64 {
        self.start + self.step * i as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn near(a: &[f64], b: &[f64]) {
        assert!(a.len() == b.len() && a.iter().zip(b).all(|(x, y)| (x - y).abs() < 1e-9), "{a:?} != {b:?}");
    }
    #[test]
    fn nice_and_ticks_as_d3() {
        type Case<'a> = ((f64, f64), usize, (f64, f64), &'a [f64]);
        let l: [Case; 8] = [
            ((0.0, 97.0), 4, (0.0, 100.0), &[0., 20., 40., 60., 80.]),
            ((0.0, 1234.0), 4, (0.0, 1500.0), &[0., 200., 400., 600., 800., 1000., 1200.]),
            ((0.0, 0.37), 5, (0.0, 0.4), &[0., 0.1, 0.2, 0.3]),
            ((3.0, 4.0), 10, (3.0, 4.0), &[3., 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8, 3.9, 4.]),
            ((-7.0, 13.0), 5, (-10.0, 15.0), &[-5., 0., 5., 10.]),
            ((0.0, 4.0), 4, (0.0, 4.0), &[0., 1., 2., 3., 4.]),
            ((0.0, 7.0), 3, (0.0, 8.0), &[0., 2., 4., 6.]),
            ((0.0, 1.0), 1, (0.0, 1.0), &[0., 1.]),
        ];
        for (d, n, nice, ticks) in l {
            let s = Linear::new(d, (0.0, 1.0));
            let e = s.nice(n).d;
            near(&[e.0, e.1], &[nice.0, nice.1]);
            near(&s.ticks(n), ticks);
        }
        assert_eq!(Linear::new((4.0, 0.0), (0.0, 1.0)).ticks(4), [4., 3., 2., 1., 0.]);
        assert_eq!(Linear::new((2.0, 2.0), (0.0, 1.0)).nice(4).d, (2.0, 2.0));
    }
    #[test]
    fn time_ticks_as_d3() {
        let u = |a, b, n| time_ticks_in(a, b, n, &|_| 0.0);
        near(&u(1798555432., 1798555732., 6), &[1798555440., 1798555500., 1798555560., 1798555620., 1798555680.]);
        near(&u(1798500000., 1798600000., 7), &(0..10).map(|i| 1798502400. + 10800. * i as f64).collect::<Vec<_>>());
        // every other day counts from the first of the month
        near(&u(1798000000., 1799000000., 7), &[1798156800., 1798329600., 1798502400., 1798675200., 1798761600., 1798934400.]);
        near(&u(1790000000., 1799000000., 5), &[1790812800., 1793491200., 1796083200., 1798761600.]);
        near(&u(1700000000., 1799000000., 5), &[1704067200., 1735689600., 1767225600., 1798761600.]);
        near(&u(1500000000., 1799000000., 4), &[1514764800., 1577836800., 1640995200., 1704067200., 1767225600.]);
    }
    #[test]
    fn time_ticks_follow_the_zone() {
        // clock goes from UTC+1 to UTC+2 at `sw`, 02:00 local time
        let sw = days(2026, 3, 29) as f64 * DAY + 3600.0;
        let off = |t: f64| if t < sw { 3600.0 } else { 7200.0 };
        let day = days(2026, 3, 28) as f64 * DAY;
        let l = time_ticks_in(day, day + 3.0 * DAY, 3, &off);
        assert!(l.len() == 3 && l.iter().all(|t| (t + off(*t)).rem_euclid(DAY) == 0.0), "{l:?}");
        let l = time_ticks_in(day, day + 2.0 * DAY, 8, &off);
        assert!(l.len() == 8 && l.iter().all(|t| (t + off(*t)).rem_euclid(21600.0) == 0.0), "{l:?}");
    }
    #[test]
    fn band_as_d3() {
        let b = Band::new(5, (40.0, 390.0), 0.12, 0.3);
        near(&[b.start, b.step, b.width], &[59.160583941605836, 63.868613138686136, 56.2043795620438]);
    }
}
