//! Incident summary (a text to copy, from the filter and the period) and the draft of a complaint to the provider of an
//! address (evidence lines in UTC). Numbers are counted only from the requests at hand; the text says what it covers.
use super::look::{act_name, dash, q_of};
use super::query::is_blocked;
use super::signs::{signs, sus_label};
use super::state::st;
use super::why::rule_name;
use super::{cut, tn};
use crate::prelude::*;
use std::collections::HashMap;

fn iso(ts: f64) -> String {
    let x = civil(ts);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", x.y, x.mo, x.d, x.h, x.mi, x.s)
}
/// Without control characters and those that turn the direction of a text.
fn clean(s: &str) -> String {
    s.chars().map(|c| if matches!(c, '\0'..='\u{1f}' | '\u{7f}'..='\u{9f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}') { ' ' } else { c }).collect()
}

/// Values by how often they came, and how many different ones there were.
#[derive(Default)]
struct Top {
    n: usize,
    l: Vec<(String, usize)>,
}
#[derive(Default)]
struct Tally {
    n: usize,
    pass: usize,
    held: usize,
    stopped: usize,
    e5: usize,
    bytes: f64,
    first: f64,
    last: f64,
    ip: Top,
    cc: Top,
    asn: Top,
    host: Top,
    page: Top,
    act: Top,
    sus: Top,
}
fn tally(evs: &[Rc<Value>], top: usize) -> Tally {
    let mut o = Tally { n: evs.len(), first: f64::INFINITY, ..Tally::default() };
    // the value at first sight keeps its place among equals
    let mut m: [HashMap<String, (usize, usize)>; 7] = Default::default();
    let mut inc = |i: usize, v: String| {
        if !v.is_empty() {
            let at = m[i].len();
            m[i].entry(v).or_insert((0, at)).0 += 1
        }
    };
    for e in evs {
        let (ts, act) = (e.g("ts").f(), e.g("act").s());
        o.first = o.first.min(ts);
        o.last = o.last.max(ts);
        if is_blocked(act) {
            o.stopped += 1;
            inc(5, act.into())
        } else if act == "chal" {
            o.held += 1;
            inc(5, act.into())
        } else {
            o.pass += 1
        }
        o.e5 += (e.g("st").f() >= 500.0) as usize;
        o.bytes += e.g("bytes").f();
        inc(0, e.g("ip").text());
        inc(1, e.g("cc").text());
        inc(2, dash(e, "asn").into());
        inc(3, e.g("host").text());
        inc(4, format!("{}{}", e.g("host").s(), e.g("path").s()));
        signs(e).iter().for_each(|s| inc(6, s.to_string()));
    }
    let mut l = m.into_iter().map(|m| {
        let n = m.len();
        let mut l: Vec<_> = m.into_iter().collect();
        l.sort_by(|a, b| b.1.0.cmp(&a.1.0).then(a.1.1.cmp(&b.1.1)));
        Top { n, l: l.into_iter().take(top).map(|(k, (n, _))| (k, n)).collect() }
    });
    for x in [&mut o.ip, &mut o.cc, &mut o.asn, &mut o.host, &mut o.page, &mut o.act, &mut o.sus] {
        *x = l.next().unwrap_or_default()
    }
    o
}

pub async fn copy_text(text: &str, done: &str) {
    // there is no clipboard outside a secure context
    let nav = window().navigator();
    if js_sys::Reflect::get(&nav, &"clipboard".into()).is_ok_and(|c| c.is_object()) && wasm_bindgen_futures::JsFuture::from(nav.clipboard().write_text(text)).await.is_ok() {
        return toast(done);
    }
    let ta = create("textarea", "");
    ta.set_val(text);
    find("#modal .dlg").unwrap_or_else(body).add(&ta);
    ta.unchecked_ref::<HtmlTextAreaElement>().select();
    let ok = document().unchecked_ref::<web_sys::HtmlDocument>().exec_command("copy").unwrap_or(false);
    ta.remove();
    if ok { toast(done) } else { toast_err(&tf("live.msg.copy_failed", &[("v", &cut(text, 200))])) }
}

// ---------- incident ----------
struct Period {
    from: i64,
    to: i64,
    filter: String,
}
fn incident_text(evs: &[Rc<Value>], p: &Period, log: bool, truncated: bool) -> String {
    let d = tally(evs, 5);
    let list = |x: &Top, f: &dyn Fn(&str) -> String| if x.l.is_empty() { "—".to_string() } else { x.l.iter().map(|(k, n)| format!("{} ({})", clean(&f(k)), fmt(*n))).collect::<Vec<_>>().join(", ") };
    let same = |s: &str| s.to_string();
    let inc = |k: &str| t(&format!("liverow.inc.{k}"));
    let mut l = vec![
        inc("head"),
        String::new(),
        format!("{}: {} – {} ({}), {}", inc("time"), tz_full(p.from as f64), tz_full(p.to as f64), tz(), spanf(p.to - p.from + 1)),
        format!("UTC: {} – {}", iso(p.from as f64), iso(p.to as f64)),
        format!("{}: {}", inc("filter"), if p.filter.is_empty() { inc("no_filter") } else { p.filter.clone() }),
    ];
    if d.n == 0 {
        l.extend([String::new(), inc("empty")]);
    } else {
        let mut based = tf(if log { "liverow.inc.based_log" } else { "liverow.inc.based_mem" }, &[("n", &d.n), ("v", &fmt(d.n)), ("a", &tz_full(d.first)), ("b", &tz_full(d.last))]);
        if truncated {
            based += &format!(" {}", inc("partial"));
        }
        let line = |k: &str, v: String| format!("- {}: {v}", inc(k));
        l.extend([
            format!("{}: {based}", inc("based")),
            String::new(),
            inc("what"),
            line("reached", fmt(d.pass)),
            line("held", fmt(d.held)),
            line("stopped", fmt(d.stopped)),
            line("errors", format!("{} ({}%)", fmt(d.e5), fmt1(100.0 * d.e5 as f64 / d.n as f64))),
            line("sent", bytesf(d.bytes)),
        ]);
        if d.act.n > 0 {
            l.push(line("acts", list(&d.act, &act_name)));
        }
        if d.sus.n > 0 {
            l.push(line("signs", list(&d.sus, &sus_label)));
        }
        let of = |x: &Top, f: &dyn Fn(&str) -> String| format!("{} · {}", fmt(x.n), list(x, f));
        l.extend([
            String::new(),
            inc("sources"),
            format!("- IP: {}", of(&d.ip, &same)),
            line("countries", of(&d.cc, &cc_name)),
            line("networks", of(&d.asn, &same)),
            String::new(),
            inc("targets"),
            line("sites", of(&d.host, &same)),
            line("pages", of(&d.page, &|x| cut(x, 120))),
        ]);
    }
    // measures: rules added in the period that still stand (the text says that removed ones are not listed)
    l.extend([String::new(), inc("measures")]);
    match bans() {
        None => l.push("- —".into()),
        Some(all) => {
            let r: Vec<&Value> = all.arr().iter().filter(|b| b.g("created").n().is_some_and(|c| c >= p.from as f64 && c <= p.to as f64 + 1.0)).collect();
            if r.is_empty() {
                l.push(format!("- {}", inc("no_measures")));
            }
            for b in r.iter().take(15) {
                let dur = b.g("duration").text();
                let by = b.g("created_by").text();
                l.push(format!(
                    "- {} · {} · {} · {}{}",
                    tz_full(b.g("created").f()),
                    inc(if b.g("action").s() == "challenge" { "m_chal" } else { "m_deny" }),
                    clean(&rule_name(b)),
                    if dur.is_empty() { "—".into() } else { dur_label(&dur) },
                    if by.is_empty() { by } else { format!(" · {}", clean(&by)) }
                ));
            }
            if r.len() > 15 {
                l.push(format!("- {}", tn("liverow.inc.more_rules", r.len() - 15)));
            }
        }
    }
    l.join("\n")
}
/// A dialog with a text to change and copy. `extra` is markup between note and text.
fn text_dialog(title: &str, note: &str, extra: &str) -> (HtmlElement, HtmlElement) {
    let title = esc(title);
    let m = open_modal(
        &format!(
            r#"<h4>{title}</h4>
  <div class="dlg-body"><p class="mut">{note}</p></div><div data-extra>{extra}</div>
  <textarea class="in mono lv-text" rows="16" spellcheck="false" aria-label="{title}"></textarea>
  <div class="dlg-foot"><button type="button" class="btn ghost" data-x>{}</button><button type="button" class="btn pri" data-ok>{}</button></div>"#,
            t("common.close"),
            t("liverow.copy")
        ),
        "lv-dlg lv-wide",
    );
    let ta = m.dlg.must("textarea");
    let x = ta.clone();
    super::click(&m.dlg, "[data-ok]", move || {
        let v = x.val();
        spawn(async move { copy_text(&v, &t("liverow.copied")).await })
    });
    (m.dlg, ta)
}
/// `evs`: fitting events in memory; `partial`: memory does not reach back to the beginning.
pub fn incident(evs: Vec<Rc<Value>>, from: i64, to: i64, filter: String, partial: bool) {
    let extra = format!("<div class=\"btnrow\"><button type=\"button\" class=\"btn sm\" data-log>{}</button><span class=\"mut small\" data-ls role=\"status\">{}</span></div>", t("liverow.inc.from_log"), t("liverow.inc.from_log_tip"));
    let (dlg, ta) = text_dialog(&t("liverow.inc.title"), &t("liverow.inc.note"), &extra);
    let p = Rc::new(Period { from, to, filter });
    ta.set_val(&incident_text(&evs, &p, false, partial));
    let (b, say) = (dlg.must("[data-log]"), dlg.must("[data-ls]"));
    b.clone().on("click", move |_| {
        b.disable(true);
        say.txt(&t("liverow.inc.reading"));
        let (dlg, ta, p, b, say) = (dlg.clone(), ta.clone(), p.clone(), b.clone(), say.clone());
        spawn(async move {
            let r = api(&format!("/api/history{}", qs(&[("from", &p.from.to_string()), ("to", &p.to.to_string()), ("limit", "5000")]))).await;
            if !dlg.is_connected() {
                return;
            }
            match r {
                Ok(d) => {
                    let l: Vec<Rc<Value>> = st(|s| d.g("events").arr().iter().filter(|e| e.g("ip").on() && s.f.fits(e, true)).map(|e| Rc::new(e.clone())).collect());
                    ta.set_val(&incident_text(&l, &p, true, d.g("truncated").on()));
                    say.txt(&t("liverow.inc.log_done"))
                }
                Err(e) => say.txt(&tf("liverow.inc.log_failed", &[("err", &e)])),
            }
            b.disable(false)
        })
    })
}

// ---------- complaint to the provider ----------
const LINES: usize = 20;
fn evidence(e: &Value) -> String {
    let q = q_of(e);
    let url = format!("{} {}{}{}{q}", e.g("method").s(), e.g("host").s(), e.g("path").s(), if q.is_empty() { "" } else { "?" });
    let ua = e.g("ua").s();
    format!("{} {} \"{}\" {} \"{}\"", iso(e.g("ts").f()), e.g("ip").s(), cut(&clean(&url), 220), e.g("st").text(), cut(&clean(if ua.is_empty() { "-" } else { ua }), 160))
}
/// English in every language of the panel: most providers read only that. `r`: who the address belongs to.
fn complaint_text(ip: &str, r: &Value, evs: &[Rc<Value>]) -> String {
    let d = tally(evs, 3);
    let mail = |k: &str| t(&format!("liverow.mail.{k}"));
    let of = |k: &str| clean(&r.g(k).text());
    let net = if !r.g("name").on() {
        String::new()
    } else if r.g("range").on() {
        format!(" ({}, {})", of("name"), of("range"))
    } else {
        format!(" ({})", of("name"))
    };
    let mut l = vec![
        format!("{}: {}", mail("to"), if r.g("abuse_email").on() { of("abuse_email") } else { mail("blank") }),
        format!("{}: {}", mail("subject"), tf("liverow.mail.subject_v", &[("ip", &ip)])),
        String::new(),
        mail("hello"),
        String::new(),
        tf("liverow.mail.intro", &[("ip", &ip), ("net", &net)]),
        String::new(),
    ];
    if d.n == 0 {
        l.push(mail("no_lines"));
    } else {
        l.push(tf("liverow.mail.seen", &[("n", &d.n), ("a", &iso(d.first)), ("b", &iso(d.last))]));
        l.push(if d.sus.l.is_empty() {
            mail("describe")
        } else {
            let names = d.sus.l.iter().map(|(k, _)| {
                mail(match k.as_str() {
                    "tarama" => "sus.scan",
                    "enjeksiyon" => "sus.injection",
                    "boş UA" => "sus.empty_ua",
                    "araç" => "sus.tool",
                    _ => "sus.other",
                })
            });
            tf("liverow.mail.signs", &[("v", &names.collect::<Vec<_>>().join(", "))])
        });
        l.extend([String::new(), mail("lines"), String::new()]);
        l.extend(evs[evs.len().saturating_sub(LINES)..].iter().map(|e| evidence(e)));
    }
    l.extend([String::new(), mail("ask"), String::new(), mail("bye"), mail("blank")]);
    l.join("\n")
}
pub async fn complaint(e: Rc<Value>, evs: Vec<Rc<Value>>) {
    let ip = e.g("ip").s();
    let extra = format!("<div class=\"warnline\">{}</div><p class=\"mut small\" data-ls role=\"status\">{}</p>", t("liverow.mail.check"), t("liverow.mail.looking"));
    let (dlg, ta) = text_dialog(&tf("liverow.mail.title", &[("ip", &ip)]), &t("liverow.mail.note"), &extra);
    let say = dlg.must("[data-ls]");
    let touched = Rc::new(Cell::new(false));
    let x = touched.clone();
    ta.on("input", move |_| x.set(true));
    ta.set_val(&complaint_text(ip, &Value::Null, &evs));
    // both questions at once: the history runs beside the one for the owner
    let past: Rc<RefCell<Option<Vec<Rc<Value>>>>> = Rc::default();
    if evs.len() < LINES {
        let (past, ip) = (past.clone(), ip.to_string());
        spawn(async move {
            let to = crate::ws::server_now().floor() as i64;
            let r = api(&format!("/api/history{}", qs(&[("ip", &ip), ("from", &(to - 3600).to_string()), ("to", &to.to_string()), ("limit", "200")]))).await;
            let l = r.map(|d| d.g("events").arr().iter().filter(|x| x.g("ip").s() == ip).map(|x| Rc::new(x.clone())).collect()).unwrap_or_default();
            *past.borrow_mut() = Some(l)
        })
    } else {
        *past.borrow_mut() = Some(vec![])
    }
    let r = api(&format!("/api/ip/{}/rdap", encode(ip))).await;
    while past.borrow().is_none() {
        sleep(30).await
    }
    if !dlg.is_connected() {
        return;
    }
    let more = past.take().unwrap_or_default();
    let (who, err) = match r {
        Ok(d) => {
            let err = d.g("err").text();
            (if err.is_empty() { d } else { Value::Null }, err)
        }
        Err(e) => (Value::Null, e.message),
    };
    if !touched.get() {
        ta.set_val(&complaint_text(ip, &who, if more.len() > evs.len() { &more } else { &evs }))
    }
    say.txt(&if who.g("abuse_email").on() {
        tf("liverow.mail.found", &[("v", &who.g("abuse_email").text())])
    } else if !err.is_empty() {
        tf("liverow.mail.failed", &[("err", &err)])
    } else {
        t("liverow.mail.not_found")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counts() {
        let e = |ip: &str, act: &str, st: i64, ts: f64| Rc::new(json!({"ip": ip, "act": act, "st": st, "ts": ts, "host": "h", "path": "/", "ua": "Mozilla", "asn": "-", "bytes": 2}));
        let d = tally(&[e("a", "-", 200, 5.0), e("b", "ban", 403, 3.0), e("b", "chal", 200, 9.0), e("c", "chal-ok", 502, 4.0)], 2);
        assert_eq!((d.n, d.pass, d.held, d.stopped, d.e5, d.bytes, d.first, d.last), (4, 2, 1, 1, 1, 8.0, 3.0, 9.0));
        assert_eq!((d.ip.n, d.ip.l), (3, vec![("b".into(), 2), ("a".into(), 1)]));
        assert_eq!(d.asn.n, 0);
        assert_eq!(iso(1_798_555_432.7), "2026-12-29T14:43:52Z");
        assert_eq!(clean("a\u{202e}b\nc"), "a b c");
    }
}
