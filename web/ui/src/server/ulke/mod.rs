//! Countries: board Open · Shadow · Challenge · Ban (drag and drop, several at once, keyboard), pending changes with a
//! simulation, timed rules, inverse mode, regions, report of a country with its ASNs, table of sites × countries.
//! Source: /api/countries, /api/countries/set, /simulate, /<cc>, /matrix
mod act;
mod board;
mod detail;
mod matrix;

use super::kit::*;
use crate::prelude::*;
use std::collections::HashMap;

pub struct Ulke;

/// Last ban or opening; it can be taken back.
struct Undo {
    host: String,
    /// Country and its state before.
    back: Vec<(String, String)>,
}
struct S {
    host: String,
    d: Value,
    sel: Vec<String>,
    last: String,
    /// Changes not applied yet: country and new state, in the order they were made.
    pend: Vec<(String, String)>,
    q: String,
    sort: String,
    all: bool,
    matrix: bool,
    detail: String,
    dur: String,
    note: String,
    hosts: Vec<String>,
    /// The server's list may be some seconds old: a state just set stays until the server says the same (at most 15 s).
    opt: HashMap<String, (String, f64)>,
    undo_deny: Option<Undo>,
    undo_open: Option<Undo>,
    sim: u32,
}
thread_local! {
    static S_: RefCell<S> = RefCell::new(S {
        host: String::new(), d: Value::Null, sel: vec![], last: String::new(), pend: vec![], q: String::new(), sort: "n".into(), all: false, matrix: false, detail: String::new(),
        dur: "perm".into(), note: String::new(), hosts: vec![], opt: HashMap::new(), undo_deny: None, undo_open: None, sim: 0,
    });
}
impl S {
    fn items(&self) -> &[Value] {
        self.d.g("items").arr()
    }
    fn item(&self, cc: &str) -> Option<&Value> {
        self.items().iter().find(|r| r.g("cc").s() == cc)
    }
    fn locked(&self, cc: &str) -> bool {
        self.item(cc).map_or_else(|| has_text(self.d.g("locked"), cc), |r| r.g("locked").on())
    }
    fn pending(&self, cc: &str) -> Option<&str> {
        self.pend.iter().find(|p| p.0 == cc).map(|p| p.1.as_str())
    }
    fn state_of<'a>(&'a self, cc: &str, state: &'a str) -> &'a str {
        if let Some(p) = self.pending(cc) {
            return p;
        }
        match self.opt.get(cc) {
            Some((to, until)) if now_ms() <= *until => to,
            _ => base(state),
        }
    }
    fn undo(&mut self, k: &str) -> &mut Option<Undo> {
        if k == "deny" { &mut self.undo_deny } else { &mut self.undo_open }
    }
    /// Keeps states just set over an older answer.
    fn apply_opt(&mut self) {
        let now = now_ms();
        let Some(Value::Array(l)) = self.d.get_mut("items") else { return };
        for r in l {
            let cc = r.g("cc").text();
            let Some((to, until)) = self.opt.get(&cc) else { continue };
            if base(r.g("state").s()) == to || now > *until {
                self.opt.remove(&cc);
            } else {
                r["state"] = to.as_str().into();
            }
        }
    }
}
/// A country with a rule for all sites is in the open column of a site.
fn base(state: &str) -> &str {
    if state.starts_with("inherit-") { "open" } else { state }
}
fn me() -> HtmlElement {
    el("#tab-ulke")
}
fn f(id: &str) -> HtmlElement {
    me().must(&format!("#{id}"))
}
/// The region's name is an identifier on the server; only what is shown is translated.
fn region(v: &str) -> String {
    let k = match v {
        "AB" => "eu",
        "Avrupa (AB dışı)" => "europe",
        "BDT / Kafkasya" => "cis",
        "Orta Doğu" => "mideast",
        "Güneydoğu Asya" => "seasia",
        "Doğu Asya" => "easia",
        "Güney Asya" => "sasia",
        "Afrika" => "africa",
        "Kuzey Amerika" => "namerica",
        "Orta Amerika / Karayipler" => "camerica",
        "Güney Amerika" => "samerica",
        "Okyanusya" => "oceania",
        _ => return v.into(),
    };
    t(&format!("rules.cty.region.{k}"))
}
fn host_name(h: &Value) -> String {
    if h.s() == "(IP ile erişim)" { t("rules.cty.ip_access") } else { h.text() }
}
fn flag(cc: &str) -> String {
    if cc.len() != 2 || !cc.bytes().all(|c| c.is_ascii_uppercase()) {
        return String::new();
    }
    cc.bytes().filter_map(|c| char::from_u32(0x1f1a5 + c as u32)).collect()
}
fn risk(v: &Value) -> &'static str {
    match v.f() {
        v if v >= 60.0 => "deny",
        v if v >= 35.0 => "chal",
        _ => "ok",
    }
}

impl Tab for Ulke {
    fn interval(&self) -> i32 {
        30000
    }
    fn init(&self, el: &HtmlElement) {
        el.html(&h![
            r#"<div class="panel">
  <div class="ph wrap"><h3>"#, t("rules.cty.title"), r#"</h3>
    <span class="seg" id="u-view"><button type="button" data-v="board" class="on">"#, t("rules.cty.v_board"), r#"</button><button type="button" data-v="matrix">"#, t("rules.cty.v_matrix"), r#"</button></span>
    <select class="in" id="u-host" title=""#, t("rules.cty.scope"), r#""><option value="">"#, t("rules.cty.all_sites"), r#"</option></select>
    <input class="in" id="u-q" type="search" placeholder=""#, t("rules.cty.search_ph"), r#"" spellcheck="false">
    <select class="in" id="u-grp"><option value="">"#, t("rules.cty.pick_region"), r#"</option></select>
    <select class="in" id="u-sort"><option value="n">"#, t("rules.cty.by_n"), r#"</option><option value="score">"#, t("rules.cty.by_score"), r#"</option><option value="name">"#, t("rules.cty.by_name"), r#"</option></select>
    <label class="chk" title=""#, t("rules.cty.all_tip"), r#""><input type="checkbox" id="u-all"> "#, t("rules.cty.all"), r#"</label>
    <span class="sp"></span>
    <details class="help"><summary>"#, t("rules.cty.help_title"), r#"</summary><div class="small mut">"#, t("rules.cty.help"), r#"</div></details></div>
  <div class="u-pend" id="u-pend" hidden></div>
  <div class="u-pend" id="u-undo" hidden></div>
  <div id="u-body"></div>
</div>
<div class="panel" id="u-detail" hidden></div>"#
        ]);
        f("u-view").on("click", |e| {
            let Some(b) = e.hit("[data-v]") else { return };
            S_.with_borrow_mut(|s| s.matrix = b.data("v") == "matrix");
            f("u-view").qa("[data-v]").iter().for_each(|x| x.cls("on", *x == b));
            quiet(load_view());
        });
        f("u-host").on("change", |_| {
            let host = f("u-host").val();
            S_.with_borrow_mut(|s| {
                s.host = host;
                s.pend.clear();
                s.opt.clear();
                s.sel.clear();
            });
            quiet(load_view());
        });
        f("u-q").on("input", |_| {
            let q = f("u-q").val().trim().to_lowercase();
            S_.with_borrow_mut(|s| s.q = q);
            board::render();
        });
        f("u-sort").on("change", |_| {
            let v = f("u-sort").val();
            S_.with_borrow_mut(|s| s.sort = v);
            board::render();
        });
        f("u-all").on("change", |_| {
            let v = f("u-all").checked();
            S_.with_borrow_mut(|s| s.all = v);
            board::render();
        });
        f("u-grp").on("change", |_| {
            let g = f("u-grp").val();
            f("u-grp").set_val("");
            let n = S_.with_borrow_mut(|s| {
                if g.is_empty() || s.d.is_null() {
                    return None;
                }
                s.sel = s.d.g("groups").g(&g).arr().iter().map(Jx::text).collect();
                s.all = true;
                Some(s.sel.len())
            });
            let Some(n) = n else { return };
            f("u-all").set_checked(true);
            board::render();
            toast(&tx!("rules.cty.group_sel", g = region(&g), n = n));
        });
        act::init();
        f("u-detail").on("click", detail::on_click);
    }
    fn refresh(&self, _: bool) -> Option<Job> {
        Some(Box::pin(load_view()))
    }
}

async fn load_view() -> Res<()> {
    if S_.with_borrow(|s| s.matrix) {
        return matrix::load().await;
    }
    load_board().await?;
    if S_.with_borrow(|s| s.hosts.is_empty()) {
        if let Ok(m) = api("/api/countries/matrix?m=60&hosts=60").await {
            fill_hosts(m.g("hosts"))
        }
    }
    let g = f("u-grp");
    if g.qa("option").len() == 1 {
        let l = S_.with_borrow(|s| joined(s.d.g("groups").entries(), "", |(k, _)| h!["<option value=\"", esc(k), "\">", esc(region(k)), "</option>"]));
        g.insert("beforeend", &l);
    }
    let cc = S_.with_borrow(|s| s.detail.clone());
    if !cc.is_empty() {
        quiet(detail::open(cc, true))
    }
    Ok(())
}
/// `m=…&host=…` of the chosen window and site.
fn scope(host: &str) -> String {
    format!("m={}{}", state().m, and("host", host))
}
async fn load_board() -> Res<()> {
    let host = S_.with_borrow(|s| s.host.clone());
    let d = api(&format!("/api/countries?{}", scope(&host))).await?;
    // another site was chosen meanwhile: its own answer is on the way
    let mine = S_.with_borrow_mut(|s| {
        if s.host != host {
            return false;
        }
        s.d = d;
        s.apply_opt();
        true
    });
    if mine {
        board::render()
    }
    Ok(())
}
fn fill_hosts(l: &Value) {
    let new: Vec<String> = S_.with_borrow_mut(|s| {
        let new: Vec<String> = l.arr().iter().map(Jx::text).filter(|h| !s.hosts.contains(h)).collect();
        s.hosts.extend_from_slice(&new);
        new
    });
    if !new.is_empty() {
        f("u-host").insert("beforeend", &joined(new, "", |h| h!["<option>", esc(h), "</option>"]))
    }
}
