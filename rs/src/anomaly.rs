//! Sites and top-level paths that get far more requests than usual (`/api/anomalies`), each with a rule that would
//! answer it when one thing stands out: a query pattern, an operator or a country.
//!
//! Usual is the same hour a week ago; with less history the same hour of the days there are, then the median minute of
//! the last day, then of the last hour. The last five minutes are held against it.

use crate::collector::Event;
use crate::db::Db;
use crate::util::{bump, literal, most_common, r};
use crate::known::{verified, Known};
use crate::App;
use indexmap::IndexMap;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

const MIN_PATH: f64 = 10.0;
const MIN_HOST: f64 = 20.0;
const MIN_EXCESS: f64 = 5.0;
/// keeps a site with next to no traffic from standing out at its first visitors
const FLOOR: f64 = 1.0;
const DOMINANT: f64 = 0.6;
const DURATION: &str = "idle7d";

type Usual = (HashMap<String, f64>, &'static str);

/// Without a port, in lower case.
fn site(h: &str) -> String {
    let h = h.trim().to_lowercase();
    match h.split_once(':') {
        Some((name, port)) if !h.starts_with('[') && !port.contains(':') => name.to_string(),
        _ => h,
    }
}

fn section(path: &str) -> String {
    let first = path.strip_prefix('/').map_or("", |p| p.split(['/', '?']).next().unwrap_or(""));
    format!("/{first}")
}

/// The names of the parameters, each once, in the order they came.
fn params(q: &str) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for k in q.trim_start_matches('?').split('&').filter(|kv| !kv.is_empty()).map(|kv| kv.split('=').next().unwrap_or("")) {
        if !out.contains(&k) {
            out.push(k);
        }
    }
    out
}

/// The median of the values and that many zeros.
fn median(mut vals: Vec<f64>, zeros: usize) -> f64 {
    let n = vals.len() + zeros;
    if n == 0 {
        return 0.0;
    }
    vals.sort_by(f64::total_cmp);
    let at = |i: usize| if i < zeros { 0.0 } else { vals[i - zeros] };
    if n % 2 == 1 { at(n / 2) } else { (at(n / 2 - 1) + at(n / 2)) / 2.0 }
}

/// Requests a minute each site usually gets, from `minute_stats`, and what that is based on.
pub fn usual(db: &Db, now: f64) -> Option<Usual> {
    let c = db.conn();
    let first: i64 = c.query_row("SELECT MIN(minute) FROM minute_stats", [], |r| r.get(0)).ok()?;
    let hour = (now / 3600.0).floor() as i64 * 3600;
    if now - first as f64 >= 86400.0 {
        let (hours, basis) = match hour - 7 * 86400 {
            week if week >= first => (vec![week], "hafta-saat"),
            _ => ((1..7).map(|k| hour - k * 86400).filter(|t| *t >= first).collect(), "gün-saat"),
        };
        if !hours.is_empty() {
            let mut total: HashMap<String, f64> = HashMap::new();
            for t in &hours {
                let mut q = c.prepare_cached("SELECT host, SUM(total) FROM minute_stats WHERE minute >= ? AND minute < ? GROUP BY host").ok()?;
                let rows = q.query_map([t, &(t + 3600)], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<f64>>(1)?))).ok()?;
                for (h, n) in rows.flatten() {
                    *total.entry(h).or_insert(0.0) += n.unwrap_or(0.0);
                }
            }
            return Some((total.into_iter().map(|(h, n)| (h, n / (60.0 * hours.len() as f64))).collect(), basis));
        }
    }
    let (from, to) = ((now - 86400.0).max(first as f64), now - 300.0);
    let span = ((to - from) / 60.0).floor();
    if span < 10.0 {
        return None;
    }
    let mut q = c.prepare("SELECT host, total FROM minute_stats WHERE minute >= ? AND minute < ?").ok()?;
    let rows = q.query_map([from as i64, to as i64], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<f64>>(1)?))).ok()?;
    let mut by: HashMap<String, Vec<f64>> = HashMap::new();
    for (h, n) in rows.flatten() {
        by.entry(h).or_default().push(n.unwrap_or(0.0));
    }
    Some((by.into_iter().map(|(h, v)| { let zeros = (span as usize).saturating_sub(v.len()); (h, median(v, zeros)) }).collect(), "medyan-24s"))
}

/// The median minute of the window before the last five; nothing when that is too short.
fn usual_in_window<'a>(evs: impl Iterator<Item = &'a Arc<Event>>, now: f64, start: f64) -> Option<f64> {
    let end = now - 300.0;
    let span = ((end - start.max(now - 3600.0)) / 60.0).floor() as i64;
    if span < 5 {
        return None;
    }
    let mut per: HashMap<i64, f64> = HashMap::new();
    for i in evs.map(|e| ((end - e.ts) / 60.0).floor() as i64).filter(|i| *i < span) {
        *per.entry(i).or_insert(0.0) += 1.0;
    }
    let zeros = (span as usize).saturating_sub(per.len());
    Some(median(per.into_values().collect(), zeros))
}

/// When the minutes above the threshold began, one quiet minute in between allowed.
fn since<'a>(evs: impl Iterator<Item = &'a Arc<Event>>, now: f64, per_minute: f64) -> i64 {
    let mut per: HashMap<i64, f64> = HashMap::new();
    for e in evs {
        *per.entry(((now - e.ts) / 60.0).floor() as i64).or_insert(0.0) += 1.0;
    }
    let (mut at, mut gap) = (None, 0);
    for i in 0..60 {
        if per.get(&i).copied().unwrap_or(0.0) >= per_minute {
            (at, gap) = (Some(now - (i + 1) as f64 * 60.0), 0);
        } else if i > 0 {
            gap += 1;
            if gap > 1 {
                break;
            }
        }
    }
    at.unwrap_or(now - 300.0) as i64
}

fn passed(e: &Event) -> bool {
    matches!(&*e.act, "-" | "chal-ok")
}

type Evs<'a> = [&'a Arc<Event>];

fn suggest(host: &str, cur: &Evs, before: &Evs, thr: f64, now: f64, start: f64, known: &dyn Known) -> Value {
    let live: Vec<&Arc<Event>> = cur.iter().copied().filter(|e| passed(e) && !known.protected(&e.ip) && !verified(known, &e.ip, &e.ua)).collect();
    if live.len() < 20 || (live.len() as f64) < 0.4 * cur.len() as f64 {
        return Value::Null;
    }
    let before: Vec<&Arc<Event>> = before.iter().copied().filter(|e| passed(e)).collect();
    let rule = |kind: &str, value: &str, note: String| json!({"kind": kind, "value": value, "host": host, "action": "challenge", "duration": DURATION, "note": note});

    // a busy path with a query pattern of its own
    let queried: Vec<(&Arc<Event>, Vec<&str>)> = live.iter().map(|e| (*e, params(&e.query))).filter(|x| !x.1.is_empty()).collect();
    if queried.len() as f64 >= 0.5 * live.len() as f64 {
        let mut freq: IndexMap<&str, u64> = IndexMap::new();
        queried.iter().flat_map(|x| &x.1).for_each(|k| bump(&mut freq, *k));
        let mut core: Vec<&str> = most_common(&freq).into_iter().filter(|x| x.1 as f64 >= 0.8 * queried.len() as f64).map(|x| x.0).take(4).collect();
        while !core.is_empty() {
            let of = |ks: &[&'_ str]| ks.iter().filter(|k| core.contains(k)).map(|k| k.to_string()).collect::<Vec<String>>();
            let mut orders: IndexMap<Vec<String>, u64> = IndexMap::new();
            queried.iter().map(|x| of(&x.1)).filter(|o| o.len() == core.len()).for_each(|o| bump(&mut orders, o));
            let order = most_common(&orders).into_iter().next().map(|x| x.0).unwrap_or_default();
            let sel: Vec<&Arc<Event>> = queried.iter().filter(|x| of(&x.1) == order).map(|x| x.0).collect();
            if order.is_empty() || (sel.len() as f64) < 0.5 * live.len() as f64 {
                core.pop();
                continue;
            }
            // by the median minute: an anomaly reaching back into the time before does not raise what is usual
            let was = usual_in_window(before.iter().copied().filter(|e| !e.query.is_empty() && of(&params(&e.query)) == order), now, start).unwrap_or(0.0);
            let factor = sel.len() as f64 / 5.0 / was.max(FLOOR);
            if factor >= thr {
                let (mut hosts, mut paths): (IndexMap<String, u64>, IndexMap<&str, u64>) = Default::default();
                for e in &sel {
                    bump(&mut hosts, site(&e.host));
                    bump(&mut paths, if e.path.is_empty() { "/" } else { &e.path });
                }
                let (path, n) = most_common(&paths)[0];
                let path = if n as f64 >= 0.5 * sel.len() as f64 {
                    literal(path)
                } else {
                    match section(path).as_str() {
                        "/" => "/[^?]*".into(),
                        s => format!("{}(/[^?]*)?", literal(s)),
                    }
                };
                let rest: String = order[1..].iter().map(|k| format!(".*&{}=", literal(k))).collect();
                let value = format!(r"^{}{path}\?(.*&)?{}={rest}", literal(&most_common(&hosts)[0].0), literal(&order[0]));
                let names = order.iter().map(|k| format!("{k}=*")).collect::<Vec<_>>().join("&");
                return rule("url", &value, format!("Sorgu kalıbı {names} son 5 dk'da {} istek (%{}, normalin {factor:.1} katı)", sel.len(), sel.len() * 100 / live.len()));
            }
            break;
        }
    }

    let n = live.len() as f64;
    let mut asns = IndexMap::new();
    live.iter().for_each(|e| bump(&mut asns, e.asn.clone()));
    let (asn, x) = most_common(&asns).swap_remove(0);
    if !matches!(&*asn, "-" | "") && !known.asn_protected(&asn) && x as f64 > DOMINANT * n {
        return rule("asn", &asn, format!("Trafiğin %{}'i {asn} {}", x as usize * 100 / live.len(), known.name(&asn)));
    }

    let mut ccs = IndexMap::new();
    live.iter().for_each(|e| bump(&mut ccs, e.cc.clone()));
    let (cc, x) = most_common(&ccs).swap_remove(0);
    let share = x as f64 / n;
    let was = if before.is_empty() { 0.0 } else { before.iter().filter(|e| e.cc == cc).count() as f64 / before.len() as f64 };
    if !matches!(&*cc, "-" | "" | "??" | "--") && share > DOMINANT && share >= was + 0.2 {
        return rule("cc", &cc, format!("Trafiğin %{}'i {cc} (olağanı %{})", (share * 100.0) as i64, (was * 100.0) as i64));
    }
    Value::Null
}

pub fn find(evs: &[Arc<Event>], usual: Option<&Usual>, thr: f64, now: f64, known: &dyn Known) -> Vec<Value> {
    let start = evs.first().map_or(now, |e| e.ts);
    let mut names: HashMap<&str, String> = HashMap::new();
    let mut by_host: IndexMap<String, Vec<&Arc<Event>>> = IndexMap::new();
    for e in evs {
        let h = names.entry(&e.host).or_insert_with(|| site(&e.host));
        if !h.is_empty() {
            match by_host.get_mut(h.as_str()) {
                Some(v) => v.push(e),
                None => {
                    by_host.insert(h.clone(), vec![e]);
                }
            }
        }
    }
    let mut out: Vec<(f64, Value)> = Vec::new();
    for (host, all) in &by_host {
        let (cur, before): (Vec<&Arc<Event>>, Vec<&Arc<Event>>) = all.iter().copied().partition(|e| e.ts >= now - 300.0);
        if (cur.len() as f64) < 5.0 * MIN_PATH {
            continue;
        }
        let (base, basis) = match usual {
            Some((by, basis)) => (by.get(host).copied().unwrap_or(0.0), *basis),
            None => match usual_in_window(before.iter().copied(), now, start) {
                Some(b) => (b, "pencere-60dk"),
                None => continue,
            },
        };
        let code = match basis {
            "hafta-saat" => "week_hour",
            "gün-saat" => "day_hour",
            "medyan-24s" => "median_24h",
            _ => "window_60m",
        };
        let mut note = |path: &str, rpm: f64, usual: f64, all: &Evs, cur: &Evs, before: &Evs| {
            let factor = rpm / usual.max(FLOOR);
            let shown = r(factor, 1);
            out.push((shown, json!({"host": host, "path": path, "now_rpm": r(rpm, 1), "baseline_rpm": r(usual, 2), "factor": shown, "basis": basis, "basis_code": code,
                                     "since": since(all.iter().copied(), now, thr * usual.max(FLOOR)), "suggestion": suggest(host, cur, before, thr, now, start, known)})));
        };
        let split = |evs: &Evs| {
            let mut by: IndexMap<String, Vec<usize>> = IndexMap::new();
            evs.iter().enumerate().for_each(|(i, e)| by.entry(section(&e.path)).or_default().push(i));
            by
        };
        let (now_by, before_by) = (split(&cur), split(&before));
        let mut found = false;
        for (path, at) in &now_by {
            let rpm = at.len() as f64 / 5.0;
            let was = before_by.get(path).map_or(&[][..], Vec::as_slice);
            let usual = if before.is_empty() { 0.0 } else { base * (was.len() as f64 / before.len() as f64) };
            if rpm < MIN_PATH || rpm / usual.max(FLOOR) < thr || rpm - usual < MIN_EXCESS {
                continue;
            }
            found = true;
            let (cur, before): (Vec<_>, Vec<_>) = (at.iter().map(|i| cur[*i]).collect(), was.iter().map(|i| before[*i]).collect());
            let both: Vec<_> = before.iter().chain(&cur).copied().collect();
            note(path, rpm, usual, &both, &cur, &before);
        }
        let rpm = cur.len() as f64 / 5.0;
        if !found && rpm >= MIN_HOST && rpm / base.max(FLOOR) >= thr && rpm - base >= MIN_EXCESS {
            note("*", rpm, base, all, &cur, &before);
        }
    }
    out.sort_by(|a, b| b.0.total_cmp(&a.0));
    out.into_iter().map(|x| x.1).collect()
}

/// `GET /api/anomalies`; `factor`: how many times the usual, when not the one in the settings.
pub fn current(app: &App, factor: Option<f64>) -> Value {
    let thr = factor.filter(|f| *f > 1.0).or_else(|| app.db.setting("alerts").and_then(|v| v["thresholds"]["anomaly_factor"].as_f64()).filter(|f| *f > 0.0)).unwrap_or(3.0);
    app.answers.keep(&format!("anomalies|{thr}"), 0, 5, || {
        let now = crate::db::now();
        find(&app.log.window(60), usual(&app.db, now).as_ref(), thr, now, &crate::known::Live::new(app, true)).into()
    })
}
