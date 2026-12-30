//! Reading the data, the shown period and the shareable address.
use super::charts::day_start;
use super::html::*;
use super::{own_api, page, root_el, st, up, Doc, Range};
use crate::prelude::*;
use std::pin::Pin;
use wasm_bindgen_futures::{future_to_promise, JsFuture};

// ---------- several requests at once ----------
type Work = Pin<Box<dyn Future<Output = ()>>>;
/// Runs all at the same time, waits for the last.
async fn together(l: Vec<Work>) {
    let a = js_sys::Array::new();
    for f in l {
        a.push(&future_to_promise(async move {
            f.await;
            Ok(JsValue::NULL)
        }));
    }
    let _ = JsFuture::from(js_sys::Promise::all(&a)).await;
}
/// Answers of several GETs, in the order asked.
pub async fn api_all(paths: Vec<String>) -> Vec<Res> {
    let out: Rc<RefCell<Vec<Option<Res>>>> = Rc::new(RefCell::new(paths.iter().map(|_| None).collect()));
    let jobs = paths.into_iter().enumerate().map(|(i, p)| {
        let out = out.clone();
        Box::pin(async move {
            let r = api(&p).await;
            out.borrow_mut()[i] = Some(r);
        }) as Work
    });
    together(jobs.collect()).await;
    out.take().into_iter().flatten().collect()
}
/// `None` for an empty answer.
pub fn doc(v: Value) -> Doc {
    v.on().then(|| Rc::new(v))
}
/// The answer, or its error as `{err}`.
pub fn doc_or_err(r: Res) -> Doc {
    doc(r.unwrap_or_else(|e| json!({ "err": e.message })))
}

// ---------- requests ----------
pub fn refresh() {
    spawn(refresh_all())
}
pub async fn refresh_all() {
    let main = async {
        load().await;
        super::nav::remember();
        together(vec![Box::pin(load_ident()), Box::pin(load_net()), Box::pin(crate::pro::ip::load())]).await
    };
    together(vec![Box::pin(main), Box::pin(load_hist()), Box::pin(load_days()), Box::pin(load_note())]).await
}

pub async fn load() {
    let s = st();
    let q = match s.range.arch {
        Some((from, to)) => format!("from={from}&to={to}"),
        None => format!("m={}", s.range.m),
    };
    if s.range.archive() && s.p.is_some() {
        if let Some(b) = root_el().q(".ipp-range") {
            b.insert("beforeend", &format!("<span class=\"mut small\" id=\"ipp-busy\">{}</span>", t("ip.load.archive")))
        }
    }
    let r = api(&own_api(&format!("profile?{q}"))).await;
    // another period was chosen meanwhile: its own answer draws
    if up(|p| p.range != s.range) {
        return;
    }
    let mut d = match r {
        Ok(d) => d,
        Err(e) => {
            let msg = t("ip.load.profile_err") + &e.message;
            if st().p.is_some() {
                toast_err(&msg);
                find_all("#ipp-busy").iter().for_each(|b| b.remove());
            } else {
                root_el().html(&format!("<div class=\"empty err\">{}</div>", esc(msg)));
            }
            return;
        }
    };
    let events = match d.get_mut("events").map(Value::take) {
        Some(Value::Array(a)) => a.into_iter().map(Rc::new).collect(),
        _ => vec![],
    };
    document().set_title(&format!("{} · {}", d.g("ip").text(), tx!("ip.load.title", n = d.g("behavior").g("n").f())));
    let archive = s.range.archive();
    up(|p| {
        p.p = Some(Rc::new(d));
        p.events = Rc::new(events);
        p.ev_min = None;
        p.min_evs = None;
        if archive {
            p.x = None
        }
    });
    page::render();
    if !archive {
        spawn(load_extra())
    }
}
/// Heavy comparisons come alone: the page shows first, these sections fill later.
async fn load_extra() {
    let range = st().range;
    let r = api(&own_api(&format!("extra?m={}", range.m))).await;
    if up(|p| p.range != range) {
        return;
    }
    let ok = r.is_ok();
    up(|p| p.x = r.ok().and_then(doc));
    if ok {
        page::render()
    }
}
/// ASN history and IPv6 clusters: read once, they hardly change while the page is open.
async fn load_net() {
    let s = st();
    let p = val(&s.p);
    let mut jobs: Vec<Work> = vec![];
    if s.asnh.is_none() && !matches!(p.g("asn").s(), "" | "-") {
        let path = format!("/api/asn/{}/days", encode(p.g("asn").s()));
        jobs.push(Box::pin(async move {
            let d = doc_or_err(api(&path).await);
            up(|p| p.asnh = d)
        }));
    }
    if s.v6.is_none() && p.g("version").i() == 6 {
        jobs.push(Box::pin(async {
            let d = doc_or_err(api(&own_api("v6")).await);
            up(|p| p.v6 = d)
        }));
    }
    if !jobs.is_empty() {
        together(jobs).await;
        page::render()
    }
}
async fn load_days() {
    let d = api(&own_api("days")).await.unwrap_or_else(|_| json!({ "days": [], "keep_days": 0 }));
    up(|p| p.days = doc(d));
    page::paint_days()
}
async fn load_hist() {
    match api(&own_api("history")).await {
        Err(e) => {
            up(|p| p.h = None);
            toast_err(&(t("ip.load.hist_err") + &e.message))
        }
        Ok(d) => {
            // rule changes are drawn into the chart as well
            let marks = !d.g("audit").arr().is_empty();
            if up(|p| {
                p.h = doc(d);
                p.p.is_some()
            }) && marks
            {
                page::render()
            } else {
                page::paint_hist()
            }
        }
    }
}
async fn load_ident() {
    let claimed = val(&st().p).g("bot").g("claimed").text();
    let bot = if claimed.is_empty() { String::new() } else { format!("?bot={}", encode(&claimed)) };
    let mut r = api_all(vec![own_api(&format!("rdns{bot}")), own_api("cloud")]).await.into_iter();
    let rdns = r.next().and_then(|r| doc(r.unwrap_or_else(|e| json!({ "steps": [{ "step": "rDNS", "ok": false, "value": e.message }] }))));
    let cloud = r.next().and_then(|r| doc(r.unwrap_or_else(|_| json!({ "loading": false, "matches": [], "sources": [] }))));
    let wait = val(&cloud).g("loading").on();
    up(|p| (p.rdns, p.cloud) = (rdns, cloud));
    page::paint_ident();
    if wait {
        after(8000, || {
            spawn(async {
                if let Ok(d) = api(&own_api("cloud")).await {
                    up(|p| p.cloud = doc(d))
                }
                page::paint_ident()
            })
        })
    }
}
pub async fn load_note() {
    let r = api_all(vec![own_api("note"), own_api("watch"), own_api("fp"), "/api/ipfp".into()]).await;
    let mut r = r.into_iter().map(|x| x.ok().and_then(doc));
    up(|p| [&mut p.note, &mut p.watch, &mut p.fpm, &mut p.fps].into_iter().for_each(|x| *x = r.next().flatten()));
    page::paint_note()
}
/// The other address of the comparison.
pub async fn load_vs(ip2: String) {
    let r = st().range;
    up(|p| p.vs = None);
    let m = if r.archive() { 60 } else { r.m };
    let d = doc_or_err(api(&format!("/api/ip/{}/profile?m={m}", encode(&ip2))).await);
    up(|p| p.vs = d);
    page::paint_vs();
    if let Some(i) = root_el().q("[name=\"vs\"]") {
        i.set_val(&ip2)
    }
}

// ---------- period ----------
fn use_range(r: Range) {
    up(|p| p.range = r);
    sync_url();
    spawn(load())
}
pub fn set_range(k: &str) {
    let now = now().floor();
    let last = |days: f64, label: &str| Range { arch: Some((now - days * 86400.0, now)), key: k.into(), label: t(label), ..Range::minutes(60) };
    let r = match k {
        "24h" => last(1.0, "ip.range.l24"),
        "7d" => last(7.0, "ip.range.l7d"),
        _ => Range::minutes(k.parse().unwrap_or(60)),
    };
    up(|p| p.live_on = p.live_on && !r.archive());
    use_range(r)
}
/// `day`: YYYYMMDD; it begins at midnight of the server, as in the daily summary.
pub fn open_day(day: i64) {
    let (y, from) = (day / 10000, day_start(day));
    use_range(Range {
        arch: Some((from, from + 86400.0)),
        key: "date".into(),
        date: format!("{y}-{:02}-{:02}", day / 100 % 100, day % 100),
        label: tx!("ip.range.day", d = day_str(day), y = y),
        ..Range::minutes(60)
    });
    let o = web_sys::ScrollToOptions::new();
    o.set_top(0.0);
    o.set_behavior(web_sys::ScrollBehavior::Smooth);
    window().scroll_to_with_scroll_to_options(&o);
}

// ---------- address: period, filter and comparison can be shared ----------
pub fn edit_url(f: impl FnOnce(&web_sys::Url)) {
    let Some(u) = window().location().href().ok().and_then(|h| web_sys::Url::new(&h).ok()) else { return };
    f(&u);
    if let Ok(h) = window().history() {
        let _ = h.replace_state_with_url(&JsValue::NULL, "", Some(&u.href()));
    }
}
pub fn sync_url() {
    let s = st();
    let r = &s.range;
    edit_url(|u| {
        u.set_search("");
        let q = u.search_params();
        if let Some((from, to)) = r.arch {
            q.set("from", &from.to_string());
            q.set("to", &to.to_string());
            for (k, v) in [("r", &r.key), ("d", &r.date)] {
                if !v.is_empty() {
                    q.set(k, v)
                }
            }
        } else if r.m != 60 {
            q.set("m", &r.m.to_string())
        }
        if !s.ev_filter.is_empty() {
            q.set("f", &s.ev_filter)
        }
    })
}
fn is_date(s: &str) -> bool {
    s.len() == 10 && s.bytes().enumerate().all(|(i, c)| if i == 4 || i == 7 { c == b'-' } else { c.is_ascii_digit() })
}
pub fn read_url() {
    let Ok(q) = window().location().search().and_then(|s| web_sys::UrlSearchParams::new_with_str(&s)) else { return };
    let get = |k: &str| q.get(k).unwrap_or_default();
    let num = |k: &str| get(k).parse::<f64>().ok().filter(|v| v.is_finite());
    let r = if let (Some(from), Some(to)) = (num("from"), num("to")) {
        let (key, date) = (get("r"), Some(get("d")).filter(|d| is_date(d)).unwrap_or_default());
        let key = or(&key, "date").to_string();
        let label = match key.as_str() {
            "24h" => t("ip.range.l24"),
            "7d" => t("ip.range.l7d"),
            _ => tx!("ip.range.custom", v = if date.is_empty() { dtf(from) } else { date.clone() }),
        };
        Range { arch: Some((from, to)), key, label, date, ..Range::minutes(60) }
    } else {
        Range::minutes(get("m").parse().ok().filter(|m| [5, 15, 30, 60].contains(m)).unwrap_or(60))
    };
    up(|p| {
        p.range = r;
        p.ev_filter = get("f");
    });
    let vs = get("vs");
    if !vs.is_empty() {
        spawn(load_vs(vs))
    }
}
