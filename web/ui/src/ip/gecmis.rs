//! History: searches the logs of 7 days (rotated .gz files too), shows a table, offers it as CSV.
use super::html::{act_tag, join};
use crate::prelude::*;

const FIELDS: [&str; 8] = ["ip", "cc", "asn", "host", "path", "status", "act", "q"];
const COLUMNS: usize = 11;
thread_local! {
    static EL: RefCell<Option<HtmlElement>> = const { RefCell::new(None) };
    /// Number of the last search: older answers are dropped.
    static SEQ: Cell<u64> = const { Cell::new(0) };
}
fn part(sel: &str) -> Option<HtmlElement> {
    EL.with_borrow(|e| e.clone())?.q(sel)
}
fn input(name: &str) -> Option<HtmlElement> {
    part(&format!("#y-form [name=\"{name}\"]"))
}
fn value(name: &str) -> String {
    input(name).map(|i| i.val()).unwrap_or_default()
}
fn set_value(name: &str, v: &str) {
    if let Some(i) = input(name) {
        i.set_val(v)
    }
}

pub struct Search;
impl Tab for Search {
    fn init(&self, el: &HtmlElement) {
        EL.with_borrow_mut(|e| *e = Some(el.clone()));
        el.html(&markup());
        let form = el.must("#y-form");
        form.on("submit", |e| {
            e.prevent_default();
            spawn(search())
        });
        form.on("input", |_| update_csv());
        // the fields are empty only after the event
        form.on("reset", |_| after(0, update_csv));
        el.must("#y-pre").on("click", |e| {
            let Some(b) = e.hit("[data-h]") else { return };
            set_value("from", &local_input(now().floor() - b.data("h").parse().unwrap_or(1.0) * 3600.0));
            set_value("to", "");
            update_csv();
            spawn(search())
        });
        update_csv()
    }
    fn params(&self, p: &Value) {
        let Some(form) = part("#y-form").filter(|_| p.on()) else { return };
        form.unchecked_ref::<web_sys::HtmlFormElement>().reset();
        for k in FIELDS.iter().filter(|k| !p.g(k).is_null()) {
            set_value(k, &p.g(k).text())
        }
        update_csv();
        spawn(search())
    }
}

fn markup() -> String {
    let opts = |l: &[(&str, String)]| join(l, "", |(v, l)| format!("<option value=\"{v}\">{l}</option>"));
    let acts = opts(&[
        ("", t("common.all")),
        ("ban", t("live.hist.act_ban")),
        ("fp", t("live.hist.act_fp")),
        ("asn", "ASN".into()),
        ("cc", t("live.hist.act_cc")),
        ("url", "URL".into()),
        ("rl", t("live.act.rl")),
        ("chal", "challenge".into()),
        ("chal-ok", t("live.act.chal_ok")),
        ("-", t("live.act.none")),
    ]);
    format!(
        r#"
      <div class="panel">
        <div class="ph"><h3>{title}</h3><span class="sub">{sub}</span></div>
        <form class="pb hist-form" id="y-form" autocomplete="off">
          <label>IP<input class="in mono" name="ip" spellcheck="false"></label>
          <label>{cc}<input class="in" name="cc" maxlength="2" placeholder="TR"></label>
          <label>ASN<input class="in mono" name="asn" placeholder="AS9121"></label>
          <label>Host<input class="in" name="host" placeholder="{host_ph}"></label>
          <label>{path}<input class="in mono" name="path" placeholder="{path_ph}"></label>
          <label>{st}<input class="in" name="status" list="y-st" placeholder="403, 4xx, 5xx"><datalist id="y-st"><option value="403"><option value="404"><option value="4xx"><option value="5xx"><option value="2xx"><option value="3xx"></datalist></label>
          <label>{act}<select class="in" name="act">{acts}</select></label>
          <label class="wide">{free}<input class="in" name="q" placeholder="{free_ph}"></label>
          <label>{from}<input class="in" type="datetime-local" name="from"></label>
          <label>{to}<input class="in" type="datetime-local" name="to"></label>
          <label>{limit}<select class="in" name="limit"><option>100</option><option selected>500</option><option>1000</option><option>5000</option></select></label>
          <div class="hist-actions">
            <div class="seg sm" id="y-pre"><button type="button" data-h="1">{last1h}</button><button type="button" data-h="24">{last24h}</button><button type="button" data-h="168">{last7d}</button></div>
            <span class="sp"></span>
            <button type="reset" class="btn ghost">{clear}</button>
            <a class="btn" id="y-csv" href="/api/history.csv" download>{csv}</a>
            <button type="submit" class="btn pri">{search}</button>
          </div>
        </form>
      </div>
      <div class="panel">
        <div class="ph"><h3>{results}</h3><span class="sp"></span><span class="sub" id="y-info">{not_searched}</span></div>
        <div class="tablewrap tall"><table class="tbl log" id="y-tbl"><thead><tr>
          <th>{ts}</th><th>IP</th><th>{cc}</th><th>ASN</th><th>{req}</th><th class="num">{st}</th><th class="num">{ms}</th><th class="num">{bytes}</th><th>User-Agent</th><th>fp</th><th>{act}</th>
        </tr></thead><tbody></tbody></table></div>
      </div>"#,
        title = t("live.hist.title"),
        sub = t("live.hist.sub"),
        cc = t("live.col.cc"),
        host_ph = t("live.hist.host_ph"),
        path = t("live.hist.path"),
        path_ph = t("live.hist.path_ph"),
        st = t("live.col.st"),
        act = t("live.col.act"),
        free = t("live.hist.free"),
        free_ph = t("live.hist.free_ph"),
        from = t("live.hist.from"),
        to = t("live.hist.to"),
        limit = t("live.hist.limit"),
        last1h = t("live.hist.last1h"),
        last24h = t("live.hist.last24h"),
        last7d = t("live.hist.last7d"),
        clear = t("live.hist.clear"),
        csv = t("live.export.csv"),
        search = t("common.search"),
        results = t("live.hist.results"),
        not_searched = t("live.hist.not_searched"),
        ts = t("live.col.ts"),
        req = t("live.col.req"),
        ms = t("live.col.ms"),
        bytes = t("live.col.bytes"),
    )
}

/// The form as a query string.
fn query(limit: &str) -> String {
    let mut l: Vec<(&str, String)> = FIELDS.iter().map(|k| (*k, value(k).trim().to_string())).collect();
    for (k, v) in &mut l {
        match *k {
            "cc" => *v = v.to_uppercase(),
            "asn" if !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()) => v.insert_str(0, "AS"),
            _ => {}
        }
    }
    for k in ["from", "to"] {
        l.push((k, from_local_input(&value(k)).map(|v| v.to_string()).unwrap_or_default()))
    }
    l.push(("limit", limit.into()));
    qs(&l.iter().map(|(k, v)| (*k, v.as_str())).collect::<Vec<_>>())
}
fn update_csv() {
    if let Some(a) = part("#y-csv") {
        a.set("href", &format!("/api/history.csv{}", query("100000")))
    }
}

async fn search() {
    let my = SEQ.get() + 1;
    SEQ.set(my);
    let (Some(info), Some(body)) = (part("#y-info"), part("#y-tbl tbody")) else { return };
    let line = |cls: &str, text: &str| body.html(&format!("<tr><td colspan=\"{COLUMNS}\" class=\"{cls}\">{text}</td></tr>"));
    info.txt(&t("live.hist.searching"));
    line("empty", &t("live.hist.searching"));
    let r = api(&format!("/api/history{}", query(&value("limit")))).await;
    if SEQ.get() != my {
        return;
    }
    let d = match r {
        Ok(d) => d,
        Err(e) => {
            info.txt(&t("live.hist.failed"));
            return line("empty err", &esc(e.message));
        }
    };
    let evs = d.g("events").arr();
    let n = fmt(evs.len());
    let cut = if d.g("truncated").on() { format!(" · <span class=\"c-chal\">{}</span>", tf("live.hist.truncated", &[("v", &n)])) } else { String::new() };
    info.html(&format!("{}{cut}", tf("live.info.events", &[("n", &evs.len()), ("v", &n)])));
    if evs.is_empty() {
        return line("empty", &t("live.hist.none"));
    }
    body.html(&join(evs.iter().rev(), "", row));
}
fn row(e: &Value) -> String {
    let query = e.g("query").text();
    let query = esc(query.strip_prefix('?').unwrap_or(&query));
    let request = format!("{} {}{}", ev(e.g("method")), ev(e.g("host")), ev(e.g("path")));
    let fp = if e.g("fp").s() == "-" { String::new() } else { ev(e.g("fp")) };
    format!(
        "<tr class=\"{}\">
      <td class=\"mono\">{}</td>
      <td><span class=\"ipl mono\" data-ip=\"{ip}\" role=\"button\" tabindex=\"0\">{ip}</span></td>
      <td>{}</td><td class=\"mono mut\">{}</td>
      <td class=\"clip w-req\" title=\"{request}{}{query}\">{request}{}</td>
      <td class=\"num st\">{}</td><td class=\"num\">{}</td><td class=\"num mut\">{}</td>
      <td class=\"clip w-ua mut\" title=\"{ua}\">{ua}</td>
      <td class=\"mono mut\">{fp}</td>
      <td>{}</td>
    </tr>",
        ev_class(e),
        dtf(e.g("ts")),
        ev(e.g("cc")),
        ev(e.g("asn")),
        if query.is_empty() { "" } else { "?" },
        if query.is_empty() { String::new() } else { format!("<span class=\"mut\">?{query}</span>") },
        ev(e.g("st")),
        fmt(e.g("ms")),
        bytesf(e.g("bytes")),
        act_tag(e),
        ip = ev(e.g("ip")),
        ua = ev(e.g("ua")),
    )
}
