//! "Block this pattern": a URL rule from a request. The key is host + path + ?query. Host and path stand as they are; the
//! names of the parameters are looked for in any order, their values are free. Without a query the path fits with or without.
use super::look::{q_of, url_of};
use super::{cut, regex};
use crate::prelude::*;

pub fn pattern_of(e: &Value) -> String {
    let mut names: Vec<(&str, bool)> = vec![];
    for p in q_of(e).split('&') {
        let (k, has) = p.split_once('=').map_or((p, false), |(k, _)| (k, true));
        if !k.is_empty() && !names.iter().any(|x| x.0 == k) {
            names.push((k, has))
        }
    }
    names.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    let path = e.g("path").s();
    let mut o = format!("^{}{}", re_esc(e.g("host").s()), re_esc(if path.is_empty() { "/" } else { path }));
    if names.is_empty() {
        return o + "(?:\\?|$)";
    }
    o += "\\?";
    for (k, has) in names {
        o += &format!("(?=(?:.*&)?{}{})", re_esc(k), if has { "=" } else { "(?:&|$)" });
    }
    o
}

struct Form {
    dlg: HtmlElement,
    ta: HtmlElement,
    /// "host · path · first parameter=" of the question to the history
    what: String,
    /// Urls of the last hour and whether there were more; or why there are none.
    past: RefCell<Option<Result<(Vec<String>, bool), String>>>,
}
impl Form {
    fn paint(&self) {
        let part = |s: &str| self.dlg.q(s);
        let (Some(hint), Some(now), Some(past)) = (part("#lv-rx-hint"), part("#lv-rx-ring"), part("#lv-rx-hist")) else { return };
        let src = self.ta.val().trim().to_string();
        let re = match regex(&src, "") {
            Ok(r) if !src.is_empty() => r,
            r => {
                hint.txt(&r.err().map_or_else(|| t("live.pattern.empty"), |e| tf("live.pattern.bad_regex", &[("err", &e)])));
                hint.set_class_name("hint bad");
                now.txt("");
                past.txt("");
                return;
            }
        };
        hint.txt(&t("live.pattern.hint"));
        hint.set_class_name("hint");
        let ring = crate::ws::ring();
        let (mut hit, mut samples) = (0, String::new());
        for k in ring.iter().map(|e| url_of(e)).filter(|k| re.test(k)) {
            hit += 1;
            if hit <= 4 {
                samples += &format!("<div class=\"mono clip\" title=\"{0}\">{0}</div>", esc(k))
            }
        }
        now.html(&format!("<div>{}</div>{samples}", tf("live.pattern.ring", &[("total", &fmt(ring.len())), ("hit", &fmt(hit))])));
        match &*self.past.borrow() {
            None => past.txt(&t("live.pattern.hist_loading")),
            Some(Err(e)) => past.html(&format!("<span class=\"c-deny\">{}</span>", tf("live.pattern.hist_failed", &[("err", &esc(e))]))),
            Some(Ok((l, more))) => {
                let n = fmt(l.iter().filter(|k| re.test(k)).count());
                past.html(&format!(
                    "<div>{}\n        <span class=\"mut\">{}</span></div>",
                    tf(if *more { "live.pattern.hist_min" } else { "live.pattern.hist" }, &[("hit", &n)]),
                    tf("live.pattern.hist_sub", &[("v", &self.what), ("total", &fmt(l.len()))])
                ))
            }
        }
    }
}
pub fn dialog(e: &Value) {
    let (host, path) = (e.g("host").text(), e.g("path").text());
    let first = q_of(e).split('&').find(|p| !p.is_empty()).and_then(|p| p.split('=').next()).unwrap_or("").to_string();
    let m = open_modal(
        &format!(
            r#"<h4>{title}</h4>
    <div class="dlg-target"><code>{url}</code><span class="mut">{sub}</span></div>
    <div class="frm">
      <label for="lv-rx">{label}</label>
      <div class="stack"><textarea class="in mono" id="lv-rx" rows="3" spellcheck="false" autocapitalize="off">{rx}</textarea>
      <div class="hint" id="lv-rx-hint"></div></div>
    </div>
    <div class="k-test lv-rxt" id="lv-rx-ring" aria-live="polite"></div>
    <div class="k-test lv-rxt" id="lv-rx-hist" aria-live="polite"></div>
    <div class="dlg-foot">
      <button type="button" class="btn ghost" data-x>{cancel}</button>
      <button type="button" class="btn warn" data-act="challenge">Challenge…</button>
      <button type="button" class="btn danger" data-act="deny">{deny}</button>
    </div>"#,
            title = t("live.pattern.title"),
            url = esc(cut(&url_of(e), 120)),
            sub = t("live.pattern.sub"),
            label = t("live.pattern.label"),
            rx = esc(pattern_of(e)),
            cancel = t("common.cancel"),
            deny = t("live.pattern.deny"),
        ),
        "lv-dlg",
    );
    let mut what = format!("{} · {}", esc(&host), esc(if path.is_empty() { "/" } else { &path }));
    if !first.is_empty() {
        what += &format!(" · {}=", esc(&first));
    }
    let f = Rc::new(Form { dlg: m.dlg.clone(), ta: m.dlg.must("#lv-rx"), what, past: RefCell::new(None) });
    f.paint();
    let g = f.clone();
    let late = debounce(150, move || g.paint());
    f.ta.on("input", move |_| late());
    for b in m.dlg.qa("[data-act]") {
        let (f, m, host, action) = (f.clone(), m.clone(), host.clone(), b.data("act"));
        b.on("click", move |_| {
            let value = f.ta.val().trim().to_string();
            if value.is_empty() || regex(&value, "").is_err() {
                return f.ta.focus_();
            }
            m.close();
            let r = Rule { host: host.clone(), action: action.clone(), push_cf: Some(false), title: t("live.pattern.rule_title"), note: "canlı log kalıbı".into(), ..Rule::of("url", &value) };
            spawn(async { drop(action_dialog(r).await) })
        })
    }
    // the history is asked by host, path and the first parameter; the pattern is applied here
    spawn(async move {
        let to = crate::ws::server_now().floor() as i64;
        let q = if first.is_empty() { String::new() } else { format!("{first}=") };
        let r = api(&format!("/api/history{}", qs(&[("host", &host), ("path", &path), ("q", &q), ("from", &(to - 3600).to_string()), ("to", &to.to_string()), ("limit", "5000")]))).await;
        let r = r.map(|d| (d.g("events").arr().iter().map(url_of).collect(), d.g("truncated").on())).map_err(|e| e.message);
        *f.past.borrow_mut() = Some(r);
        if f.dlg.is_connected() {
            f.paint()
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn patterns() {
        let p = |path: &str, q: &str| pattern_of(&json!({"host": "a.com", "path": path, "query": q}));
        assert_eq!(p("/x", ""), "^a\\.com/x(?:\\?|$)");
        assert_eq!(p("", "?b=2&a&b=3&&=1"), "^a\\.com/\\?(?=(?:.*&)?a(?:&|$))(?=(?:.*&)?b=)");
    }
}
