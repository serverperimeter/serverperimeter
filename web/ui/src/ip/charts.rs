//! Time charts: per minute, per second, daily history, the persistent hourly summary.
use super::html::*;
use super::Page;
use crate::prelude::*;
use std::collections::HashMap;

/// Series of the stacked chart: field, colour, name.
fn series() -> [(&'static str, &'static str, String); 5] {
    [
        ("ok", "var(--ok)", t("ip.tl.ok")),
        ("e4", "var(--s4)", "4xx".into()),
        ("e5", "var(--e5)", "5xx".into()),
        ("chal", "var(--chal)", "challenge".into()),
        ("blk", "var(--deny)", t("ip.w.blocked_l")),
    ]
}

/// Stacked columns, one per step; clicking one filters the events.
pub fn timeline(rows: &[Value], audit: &[Value]) -> String {
    let Some(first) = rows.first() else { return String::new() };
    let (w, h, pad) = (900.0, 150.0, 22.0);
    let bw = (w - pad) / rows.len() as f64;
    let ser = series();
    let tot = |s: &Value| ser.iter().map(|x| s.g(x.0).f()).sum::<f64>();
    let max = rows.iter().map(tot).fold(1.0, f64::max);
    // rule changes (audit log) within the chart: a vertical line each
    let (t0, step) = (first.g("t").f(), first.g("w").f());
    let span = step * rows.len() as f64;
    let marks = join(
        audit.iter().filter(|a| {
            let (ts, act) = (a.g("ts").f(), a.g("action").s());
            ts >= t0 && ts < t0 + span && !["ip.", "case.", "auth."].iter().any(|p| act.starts_with(p))
        }),
        "",
        |a| {
            let (x, act, pl) = (pad + (a.g("ts").f() - t0) / span * (w - pad), a.g("action").s(), a.g("payload"));
            let c = if ["expire", "remove", "undo"].iter().any(|p| act.contains(p)) { "var(--ok)" } else { "var(--deny)" };
            format!(
                "<line x1=\"{x:.1}\" x2=\"{x:.1}\" y1=\"14\" y2=\"{}\" stroke=\"{c}\" stroke-dasharray=\"3 2\" stroke-width=\"1.5\"><title>{} · {} {} {} ({})</title></line>",
                h - 14.0,
                dtf(a.g("ts")),
                esc(act),
                ev(pl.g("value")),
                ev(pl.g("action")),
                ev(a.g("actor"))
            )
        },
    );
    let (mut g, mut hit) = (String::new(), String::new());
    for (i, s) in rows.iter().enumerate() {
        let (x, mut y, at) = (pad + i as f64 * bw, h - 16.0, hms(s.g("t")));
        for (k, color, _) in &ser {
            let n = s.g(k).f();
            if n == 0.0 {
                continue;
            }
            let bh = (h - 22.0) * n / max;
            y -= bh;
            g += &format!("<rect x=\"{x:.1}\" y=\"{y:.1}\" width=\"{:.1}\" height=\"{bh:.1}\" fill=\"{color}\"><title>{at} · {k}: {n}</title></rect>", (bw - 1.0).max(1.0));
        }
        let when = if s.g("w").f() >= 3600.0 { dtf(s.g("t")) } else { at };
        hit += &format!(
            "<rect class=\"ipp-hit\" data-min=\"{}\" data-w=\"{}\" x=\"{x:.1}\" y=\"0\" width=\"{bw:.1}\" height=\"{}\"><title>{when} · {}</title></rect>",
            ev(s.g("t")),
            ev(s.g("w")),
            h - 14.0,
            tx!("ip.tl.hit", n = tot(s))
        );
    }
    let tick = |v: &Value| if step * 60.0 > 86400.0 { dtm(v) } else if step < 60.0 { hms(v) } else { hm(v) };
    let ticks = join([0usize, 15, 30, 45, 59].into_iter().filter_map(|i| Some((i, rows.get(i)?))), "", |(i, s)| {
        let end = i == 59;
        format!("<text x=\"{:.1}\" y=\"{}\" class=\"ipp-ax\"{}>{}</text>", pad + i as f64 * bw + if end { bw } else { 0.0 }, h - 2.0, if end { " text-anchor=\"end\"" } else { "" }, tick(s.g("t")))
    });
    let legend = join(&ser, "", |(_, c, l)| format!("<span><i style=\"background:{c}\"></i>{}</span>", esc(l)));
    format!(
        "<svg class=\"ipp-tl\" viewBox=\"0 0 {w} {h}\" preserveAspectRatio=\"none\" role=\"img\" aria-label=\"{}\">
    <text x=\"0\" y=\"12\" class=\"ipp-ax\">{}</text>{g}{ticks}{marks}{hit}</svg><div class=\"ipp-legend\">{legend}<span><i style=\"background:var(--deny);width:2px\"></i>{}</span><span><i style=\"background:var(--ok);width:2px\"></i>{}</span>{}</div>",
        t("ip.tl.aria60"),
        fmt(max),
        t("ip.tl.rule_add"),
        t("ip.tl.rule_del"),
        mut_(t("ip.tl.hint"))
    )
}

/// Last 5 minutes, per second: total and blocked.
pub fn seconds(b: &Value) -> String {
    let rows = b.g("per_second").arr();
    let (w, h, t0) = (900.0, 90.0, b.g("sec_t0").f());
    let bw = w / rows.len().max(1) as f64;
    let max = rows.iter().map(|x| x.at(0).f()).fold(1.0, f64::max);
    let mut g = String::new();
    for (i, r) in rows.iter().enumerate() {
        let (n, blk) = (r.at(0).f(), r.at(1).f());
        if n == 0.0 {
            continue;
        }
        let (bh, hb, x, cw, at) = ((h - 16.0) * n / max, (h - 16.0) * blk / max, i as f64 * bw, (bw - 0.4).max(1.0), hms(t0 + i as f64));
        g += &format!("<rect x=\"{x:.1}\" y=\"{:.1}\" width=\"{cw:.1}\" height=\"{:.1}\" fill=\"var(--acc)\"><title>{at} · {}</title></rect>", h - 12.0 - bh, bh - hb, tx!("ip.u.req", n = n));
        if blk > 0.0 {
            g += &format!("<rect x=\"{x:.1}\" y=\"{:.1}\" width=\"{cw:.1}\" height=\"{hb:.1}\" fill=\"var(--deny)\"><title>{at} · {}</title></rect>", h - 12.0 - hb, tx!("ip.u.blocked", n = blk));
        }
    }
    let ticks = join([0, 60, 120, 180, 240, 299], "", |i| {
        let (end, i) = (i == 299, i as f64);
        format!("<text x=\"{:.1}\" y=\"{}\" class=\"ipp-ax\"{}>{}</text>", i * bw + if end { bw } else { 0.0 }, h - 1.0, if end { " text-anchor=\"end\"" } else { "" }, hms(t0 + i))
    });
    format!(
        "<svg class=\"ipp-tl sm\" viewBox=\"0 0 {w} {h}\" preserveAspectRatio=\"none\" role=\"img\" aria-label=\"{}\"><text x=\"0\" y=\"10\" class=\"ipp-ax\">{}/{}</text>{g}{ticks}</svg>",
        t("ip.tl.aria5"),
        fmt(max),
        unit("s")
    )
}

/// Opacity of a heat map cell.
pub fn heat(n: f64, max: f64) -> String {
    if n > 0.0 { format!("{:.2}", 0.15 + 0.85 * (n / max).sqrt()) } else { "0".into() }
}

// ---------- persistent daily summary (ip_day) ----------
const DAILY: &str = "gunluk-gecmis";
pub fn days_html(s: &Page) -> String {
    let d = val(&s.days);
    if !d.on() {
        return sect("ip.sec.days", &empty(t("common.loading")), DAILY);
    }
    let rows = d.g("days").arr();
    let keep = d.g("keep_days");
    let note = format!("<div class=\"mut small ipp-note\">{} {}</div>", tx!("ip.day.note", d = keep.text()), t(if d.g("backfill").on() { "ip.day.bf_done" } else { "ip.day.bf_run" }));
    let Some((today, prev)) = rows.split_last() else {
        return sect("ip.sec.days", &(empty(t("ip.day.empty")) + &note), DAILY);
    };
    let first = rows.iter().map(|r| r.g("first").f()).fold(f64::INFINITY, f64::min);
    let last = rows.iter().map(|r| r.g("last").f()).fold(0.0, f64::max);
    let no = |r: &Value| {
        let d = r.g("day").i();
        days(d / 10000, d / 100 % 100, d % 100)
    };
    let gap = rows.windows(2).map(|x| no(&x[1]) - no(&x[0]) - 1).fold(0, i64::max);
    let n = |r: &Value| r.g("n").f();
    let avg = (!prev.is_empty()).then(|| prev.iter().map(n).sum::<f64>() / prev.len() as f64);
    let ratio = avg.filter(|a| *a > 0.0).map(|a| n(today) / a);
    let kp = format!(
        "<div class=\"ipp-kpis sm\">{}{}{}{}{}{}</div>",
        kvt("ip.k.first_seen", dtf(first), ""),
        kvt("ip.k.last_seen", dtf(last), ""),
        kvt("ip.k.days_seen", format!("{} / {}", fmt(rows.len()), keep.text()), ""),
        kvt("ip.k.max_gap", if gap > 0 { tx!("core.unit.days", n = gap) } else { t("ip.w.none") }, ""),
        kvt("ip.k.total_req", fmt(rows.iter().map(n).sum::<f64>()), ""),
        kvt("ip.k.last_avg", ratio.map_or_else(|| t("ip.k.first_day"), |r| format!("{} / {} (×{})", fmt(n(today)), fmt1(avg), fmt1(r))), if ratio.is_some_and(|r| r >= 5.0) { "c-chal" } else { "" }),
    );
    // stacked column per day
    let (w, h) = (900.0, 130.0);
    let (bw, max) = (w / rows.len() as f64, rows.iter().map(n).fold(1.0, f64::max));
    let mut g = String::new();
    for (i, r) in rows.iter().enumerate() {
        let (x, y0, blk, chal, name) = (i as f64 * bw, h - 16.0, r.g("blk").f(), r.g("chal").f(), day_str(r.g("day").i()));
        let of = |v: f64| ((h - 26.0) * v / max).max(0.0);
        let (ok, ch, bl) = (of(n(r) - blk - chal), of(chal), of(blk));
        let mut y = y0;
        for (bh, c) in [(ok, "ok"), (ch, "chal"), (bl, "deny")] {
            y -= bh;
            g += &format!("<rect x=\"{}\" y=\"{y}\" width=\"{}\" height=\"{bh}\" fill=\"var(--{c})\"/>", x + 2.0, bw - 4.0);
        }
        g += &format!(
            "<rect class=\"ipp-hit\" data-day=\"{}\" x=\"{x}\" y=\"0\" width=\"{bw}\" height=\"{}\"><title>{name} · {}</title></rect><text x=\"{}\" y=\"{}\" class=\"ipp-ax\" text-anchor=\"middle\">{name}</text>",
            r.g("day").i(),
            h - 14.0,
            tx!("ip.day.tip", n = n(r), b = blk, c = chal),
            x + bw / 2.0,
            h - 2.0
        );
    }
    let chart = format!(
        "<svg class=\"ipp-tl\" viewBox=\"0 0 {w} {h}\" preserveAspectRatio=\"none\" role=\"img\" aria-label=\"{}\"><text x=\"0\" y=\"10\" class=\"ipp-ax\">{}</text>{g}</svg>
    <div class=\"ipp-legend\"><span><i style=\"background:var(--ok)\"></i>{}</span><span><i style=\"background:var(--chal)\"></i>challenge</span><span><i style=\"background:var(--deny)\"></i>{}</span>{}</div>",
        t("ip.day.aria"),
        fmt(max),
        t("ip.w.passed"),
        t("ip.w.blocked_l"),
        mut_(t("ip.day.hint"))
    );
    // day × hour
    let hmax = rows.iter().flat_map(|r| r.g("hrs").arr()).map(|v| v.f()).fold(1.0, f64::max);
    let cells = join(rows.iter().rev(), "", |r| {
        let name = day_str(r.g("day").i());
        let tds = join(r.g("hrs").arr().iter().enumerate(), "", |(i, v)| format!("<td style=\"--a:{}\" title=\"{name} {i}:00 · {}\"></td>", heat(v.f(), hmax), tx!("ip.u.req", n = v.f())));
        format!("<tr><th>{name}</th>{tds}</tr>")
    });
    let table = format!("<table class=\"ipp-heat\"><thead><tr><th></th>{}</tr></thead><tbody>{cells}</tbody></table>", join(0..24, "", |h| format!("<th>{h}</th>")));
    sect("ip.sec.days", &(kp + &chart + &note), DAILY) + &sec(&t("ip.sec.dayhour"), &table, &t("ip.sub.heat"), "gun-saat")
}

/// Start of an ip_day day (YYYYMMDD in the zone of the server).
pub fn day_start(day: i64) -> f64 {
    tz_epoch(day / 10000, day / 100 % 100, day % 100, 0, 0, 0, Some(&server_tz()))
}
/// Requests per hour (start of the hour → count) of the persistent summary.
pub fn hour_map(s: &Page) -> HashMap<i64, f64> {
    let mut m = HashMap::new();
    for d in val(&s.days).g("days").arr() {
        let t0 = day_start(d.g("day").i()) as i64;
        for (h, v) in d.g("hrs").arr().iter().enumerate().filter(|x| x.1.on()) {
            m.insert(t0 + h as i64 * 3600, v.f());
        }
    }
    m
}

/// Archive view: hourly counts of the persistent summary cover the whole range, unlike the sample of events.
pub fn full_html(s: &Page, p: &Value) -> String {
    let Some((from, to)) = s.range.arch.filter(|_| s.days.is_some()) else { return String::new() };
    let m = hour_map(s);
    let start = (from / 3600.0).floor() as i64 * 3600;
    let bins: Vec<(i64, f64)> = (start..to.ceil() as i64).step_by(3600).map(|ts| (ts, m.get(&ts).copied().unwrap_or(0.0))).collect();
    let (Some(first), Some(last)) = (bins.first(), bins.last()) else { return String::new() };
    let (tot, max) = (bins.iter().map(|b| b.1).sum::<f64>(), bins.iter().map(|b| b.1).fold(1.0, f64::max));
    let (w, h) = (1000.0, 90.0);
    let bw = w / bins.len() as f64;
    let rects = join(bins.iter().enumerate().filter(|x| x.1.1 > 0.0), "", |(i, (ts, n))| {
        let bh = (h - 18.0) * n / max;
        format!(
            "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{bh:.1}\" fill=\"var(--acc)\"><title>{} · {}</title></rect>",
            i as f64 * bw,
            h - 14.0 - bh,
            (bw - 1.0).max(1.0),
            dtf(*ts),
            tx!("ip.u.req_v", n = n, v = fmt(*n))
        )
    });
    let a = p.g("archive");
    let shown = a.g("n").f();
    let cover = if a.g("truncated").on() {
        tx!("ip.full.part", v = fmt(tot), s = fmt(shown), p = if tot > 0.0 { round(shown / tot * 100.0) } else { 0.0 })
    } else {
        tx!("ip.full.whole", v = fmt(tot), s = fmt(shown))
    };
    let body = format!(
        "<div class=\"small\">{cover}</div>
    <svg viewBox=\"0 0 {w} {h}\" class=\"ipp-chart\" preserveAspectRatio=\"none\">{rects}<text x=\"0\" y=\"{y}\" class=\"ipp-ax\">{}</text><text x=\"{w}\" y=\"{y}\" class=\"ipp-ax\" text-anchor=\"end\">{}</text></svg>",
        dtf(first.0),
        dtf(last.0),
        y = h - 1.0
    );
    sec(&t("ip.sec.full"), &body, &t("ip.sub.full"), "tam-kapsam-kalici-ozet")
}
