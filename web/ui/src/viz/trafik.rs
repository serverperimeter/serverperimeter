//! Tab "trafik": sankey, treemap (query pattern → URL rule), sunburst, response times, hour × day heat map.
use super::common::{empty_err, start};
use super::heatmap::draw_heatmap;
use super::latency::draw_latency;
use super::sunburst::draw_sunburst;
use super::treemap_chart::{draw_treemap, NOQUERY};
use super::draw_sankey;
use crate::prelude::*;

#[derive(Default)]
struct State {
    el: Option<HtmlElement>,
    /// Last answers, for drawing again when the size changes.
    sankey: Rc<Value>,
    tree: Rc<Value>,
    sun: Rc<Value>,
    lat: Rc<Value>,
    heat: Rc<Value>,
    lhost: String,
    hhost: String,
    metric: String,
}
thread_local! {
    static S: RefCell<State> = RefCell::default();
}
fn get<T>(f: impl FnOnce(&mut State) -> T) -> T {
    S.with_borrow_mut(f)
}
fn at(id: &str) -> HtmlElement {
    get(|s| s.el.clone()).expect("tab").must(&format!("#{id}"))
}

/// Regular expression of a URL rule for a leaf of the treemap (HAProxy PCRE over host + path?query). The root path
/// matches "/" alone; others cover what lies below them, because the treemap joins paths to their first two parts.
pub fn url_regex(host: &str, path: &str, pattern: &str) -> String {
    let p = path.trim_end_matches('/');
    let mut base = format!("^{}", re_esc(host));
    if p.is_empty() {
        base.push('/');
    } else {
        base += &format!("{}{}(?:/[^?]*)?", if p.starts_with('/') { "" } else { "/" }, re_esc(p));
    }
    let names: Vec<&str> = if pattern == NOQUERY || pattern == "-" { vec![] } else { pattern.split('&').filter_map(|s| s.split('=').next()).filter(|s| !s.is_empty()).collect() };
    if names.is_empty() {
        return base + "$";
    }
    base + "\\?" + &names.iter().map(|n| format!("(?=(?:.*&)?{}=)", re_esc(n))).collect::<String>()
}

pub struct Trafik;
impl Tab for Trafik {
    fn interval(&self) -> i32 {
        30_000
    }
    fn init(&self, el: &HtmlElement) {
        get(|s| {
            s.el = Some(el.clone());
            s.metric = Some(pref("hmMetric").text()).filter(|m| !m.is_empty()).unwrap_or_else(|| "n".into());
        });
        el.html(&format!(
            r#"<div class="panel">
  <div class="ph"><h3>{flow}</h3><span class="sub">{flow_sub}</span></div>
  <div class="chart" id="t-sankey"></div>
</div>
<div class="cols-2-1">
  <div class="panel">
    <div class="ph"><h3>{url}</h3><span class="sub">{url_sub}</span></div>
    <div class="chart" id="t-tree"></div>
  </div>
  <div class="panel">
    <div class="ph"><h3>{dist}</h3><span class="sub">{dist_sub}</span></div>
    <div class="chart" id="t-sun"></div>
  </div>
</div>
<div class="cols-1-1">
  <div class="panel">
    <div class="ph wrap"><h3>{latency}</h3>
      <select class="in sm" id="t-lhost" aria-label="Host"><option value="">{all}</option></select>
      <span class="sp"></span><span class="pcts" id="t-pcts"></span></div>
    <div class="chart" id="t-lat"></div>
  </div>
  <div class="panel">
    <div class="ph wrap"><h3>{hour_day}</h3><span class="sub">{last7}</span><span class="sp"></span>
      <div class="seg sm" id="t-metric">
        <button type="button" data-v="n">{requests}</button><button type="button" data-v="blocked">{blocked}</button><button type="button" data-v="rate">{blocked_pct}</button>
      </div>
      <select class="in sm" id="t-hhost" aria-label="Host"><option value="">{all}</option></select></div>
    <div class="chart" id="t-heat"></div>
  </div>
</div>"#,
            flow = t("dash.trafik.flow"),
            flow_sub = t("dash.trafik.flow_sub"),
            url = t("dash.trafik.url"),
            url_sub = t("dash.trafik.url_sub"),
            dist = t("dash.trafik.dist"),
            dist_sub = t("dash.trafik.dist_sub"),
            latency = t("dash.trafik.latency"),
            all = t("dash.msg.all_hosts_lc"),
            hour_day = t("dash.trafik.hour_day"),
            last7 = t("dash.trafik.last7"),
            requests = t("dash.w.requests"),
            blocked = t("dash.w.blocked"),
            blocked_pct = t("dash.trafik.blocked_pct"),
        ));
        at("t-lhost").on("change", |_| {
            let v = at("t-lhost").val();
            get(|s| s.lhost = v);
            spawn(async {
                if let Err(e) = load_latency().await {
                    empty_err(&at("t-lat"), &esc(e.message))
                }
            })
        });
        at("t-hhost").on("change", |_| {
            let v = at("t-hhost").val();
            get(|s| s.hhost = v);
            spawn(async {
                if let Err(e) = load_heat().await {
                    empty_err(&at("t-heat"), &esc(e.message))
                }
            })
        });
        at("t-metric").on("click", |e| {
            let Some(b) = e.hit("button") else { return };
            let v = b.data("v");
            set_pref("hmMetric", v.as_str());
            get(|s| s.metric = v);
            paint_metric();
            paint_heat()
        });
        paint_metric();
    }
    fn refresh(&self, _force: bool) -> Option<Job> {
        Some(Box::pin(async {
            let m = state().m;
            let sankey = start(async move {
                let d = Rc::new(api(&format!("/api/sankey?m={m}")).await?);
                get(|s| s.sankey = d.clone());
                draw_sankey(&at("t-sankey"), &d);
                Ok(())
            });
            let tree = start(async move {
                let d = Rc::new(api(&format!("/api/treemap?m={m}")).await?);
                get(|s| s.tree = d.clone());
                draw_treemap(&at("t-tree"), &d, pick);
                Ok(())
            });
            let sun = start(async move {
                let d = Rc::new(api(&format!("/api/sunburst?m={m}")).await?);
                get(|s| s.sun = d.clone());
                draw_sunburst(&at("t-sun"), &d);
                Ok(())
            });
            let (lat, heat) = (start(load_latency()), start(load_heat()));
            let hosts = start(async {
                if load_stats(false).await.is_ok() {
                    fill_hosts()
                }
            });
            let mut first = Ok(());
            for (id, job) in [("t-sankey", sankey), ("t-tree", tree), ("t-sun", sun), ("t-lat", lat), ("t-heat", heat)] {
                let r: Res<()> = job.await.unwrap_or(Ok(()));
                if let Err(e) = r {
                    let b = at(id);
                    if b.q("svg").is_none() {
                        empty_err(&b, &tf("dash.msg.load_failed", &[("e", &esc(&e.message))]));
                    }
                    if first.is_ok() {
                        first = Err(e);
                    }
                }
            }
            let _ = hosts.await;
            first
        }))
    }
    fn resize(&self) {
        let (sankey, tree, sun, lat) = get(|s| (s.sankey.clone(), s.tree.clone(), s.sun.clone(), s.lat.clone()));
        if sankey.on() {
            draw_sankey(&at("t-sankey"), &sankey);
        }
        if tree.on() {
            draw_treemap(&at("t-tree"), &tree, pick);
        }
        if sun.on() {
            draw_sunburst(&at("t-sun"), &sun);
        }
        if lat.on() {
            draw_latency(&at("t-lat"), &lat);
        }
        paint_heat()
    }
}

async fn load_latency() -> Res<()> {
    let (m, host) = (state().m.to_string(), get(|s| s.lhost.clone()));
    let d = Rc::new(api(&format!("/api/latency{}", qs(&[("m", &m), ("host", &host)]))).await?);
    get(|s| s.lat = d.clone());
    draw_latency(&at("t-lat"), &d);
    let p = |k: &str| esc(msf(d.g(k)));
    at("t-pcts").html(&if d.g("p50").is_null() {
        String::new()
    } else {
        format!("<span>p50 <b>{}</b></span><span class=\"c-chal\">p95 <b>{}</b></span><span class=\"c-deny\">p99 <b>{}</b></span>", p("p50"), p("p95"), p("p99"))
    });
    Ok(())
}
async fn load_heat() -> Res<()> {
    let host = get(|s| s.hhost.clone());
    let d = Rc::new(api(&format!("/api/heatmap{}", qs(&[("days", "7"), ("host", &host)]))).await?);
    get(|s| s.heat = d);
    paint_heat();
    Ok(())
}
fn paint_heat() {
    let (d, metric) = get(|s| (s.heat.clone(), s.metric.clone()));
    if d.on() {
        draw_heatmap(&at("t-heat"), d.g("cells"), &metric)
    }
}
fn paint_metric() {
    let m = get(|s| s.metric.clone());
    at("t-metric").qa("button").iter().for_each(|b| b.cls("on", b.data("v") == m));
}
fn fill_hosts() {
    let Some(st) = stats() else { return };
    let hosts: Vec<String> = st.g("hosts").arr().iter().map(|h| h.g("host").text()).collect();
    let (l, h) = get(|s| (s.lhost.clone(), s.hhost.clone()));
    for (id, cur) in [("t-lhost", l), ("t-hhost", h)] {
        let sel = at(id);
        let have: Vec<String> = sel.qa("option").iter().skip(1).map(|o| o.val()).collect();
        if have == hosts {
            continue;
        }
        let opts: String = hosts.iter().map(|h| format!("<option{}>{}</option>", if *h == cur { " selected" } else { "" }, esc(h))).collect();
        sel.html(&format!("<option value=\"\">{}</option>{opts}", t("dash.msg.all_hosts_lc")));
    }
}
fn pick(host: &str, path: &str, pattern: &str) {
    let q = if pattern.is_empty() { String::new() } else { format!("?{pattern}") };
    let note = super::common::head(&format!("{host}{path}{q}"), 120);
    go("kurallar", json!({ "prefill": { "kind": "url", "value": url_regex(host, path, pattern), "action": "deny", "note": note } }));
}

#[cfg(test)]
mod tests {
    use super::url_regex;
    #[test]
    fn rules_from_leaves() {
        assert_eq!(url_regex("a.com", "/", ""), r"^a\.com/$");
        assert_eq!(url_regex("a.com", "", "(sorgusuz)"), r"^a\.com/$");
        assert_eq!(url_regex("a.com", "/x/y/", ""), r"^a\.com/x/y(?:/[^?]*)?$");
        assert_eq!(url_regex("a.com", "x", "id=*&q.r=1&"), r"^a\.com/x(?:/[^?]*)?\?(?=(?:.*&)?id=)(?=(?:.*&)?q\.r=)");
    }
}
