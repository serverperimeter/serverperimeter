//! Clicks, dragging and keys on the board, and the requests that change countries.
use super::board::{mark_sel, render, render_undo};
use super::*;

pub fn init() {
    let body = f("u-body");
    body.on("click", on_click);
    body.on("dragstart", |e| {
        let Some(cc) = e.hit("[data-cc]").map(|c| c.data("cc")) else { return };
        let ccs = S_.with_borrow_mut(|s| {
            if !s.sel.contains(&cc) {
                s.sel = vec![cc];
            }
            s.sel.join(",")
        });
        mark_sel();
        if let Some(d) = drag(&e) {
            let _ = d.set_data("text/plain", &ccs);
            d.set_effect_allowed("move");
        }
    });
    body.on("dragover", |e| {
        if let Some(c) = e.hit("[data-col]") {
            e.prevent_default();
            c.cls("over", true);
        }
    });
    body.on("dragleave", |e| {
        let to = e.mouse().related_target().and_then(|t| t.dyn_into::<web_sys::Node>().ok());
        if let Some(c) = e.hit("[data-col]").filter(|c| !c.contains(to.as_ref())) {
            c.cls("over", false)
        }
    });
    body.on("drop", |e| {
        let Some(c) = e.hit("[data-col]") else { return };
        e.prevent_default();
        c.cls("over", false);
        let to = c.data("col");
        let ccs: Vec<String> = drag(&e).and_then(|d| d.get_data("text/plain").ok()).unwrap_or_default().split(',').filter(|c| !c.is_empty()).map(String::from).collect();
        // several countries wait for a confirmation, a single one is applied at once
        let [cc] = ccs.as_slice() else { return move_to(ccs, &to) };
        if S_.with_borrow(|s| blocks(&to) && s.locked(cc)) {
            return toast_err(&t("rules.cty.locked"));
        }
        spawn(apply(ccs, to, true));
    });
    let pend = f("u-pend");
    pend.on("click", |e| {
        if let Some(b) = e.hit("[data-pc]") {
            on_pend(&b)
        }
    });
    pend.on("change", |e| {
        if let Some(x) = e.hit("#u-dur") {
            S_.with_borrow_mut(|s| s.dur = x.val())
        }
    });
    pend.on("input", |e| {
        if let Some(x) = e.hit("#u-note") {
            S_.with_borrow_mut(|s| s.note = x.val())
        }
    });
    f("u-undo").on("click", |e| {
        if let Some(b) = e.hit("[data-undo]") {
            spawn(undo(b.data("undo")))
        }
    });
    listen(&document(), "keydown", on_key);
}
fn blocks(to: &str) -> bool {
    matches!(to, "deny" | "chal")
}

fn on_key(e: Event) {
    if me().offset_parent().is_none() || S_.with_borrow(|s| s.matrix) || document().active_element().is_some_and(|a| a.is("input,select,textarea")) {
        return;
    }
    let to = match e.key().to_lowercase().as_str() {
        "escape" => {
            S_.with_borrow_mut(|s| s.sel.clear());
            return mark_sel();
        }
        "z" => {
            if S_.with_borrow_mut(|s| s.pend.pop()).is_some() {
                render()
            }
            return;
        }
        "a" => "open",
        "s" => "shadow",
        "c" => "chal",
        "b" => "deny",
        _ => return,
    };
    // Ctrl+C and the like belong to the browser
    let k = e.kbd();
    let sel = S_.with_borrow(|s| s.sel.clone());
    if sel.is_empty() || k.ctrl_key() || k.meta_key() || k.alt_key() {
        return;
    }
    e.prevent_default();
    move_to(sel, to);
}

fn on_click(e: Event) {
    if let Some(td) = e.hit(".u-cell") {
        return spawn(matrix::cell_click(td));
    }
    if e.hit("[data-inv]").is_some() {
        return spawn(inverse());
    }
    if let Some(b) = e.hit("[data-openall]") {
        return spawn(open_all(b.data("openall")));
    }
    let Some(c) = e.hit("[data-cc]") else { return };
    let cc = c.data("cc");
    if e.hit("[data-info]").is_some() {
        quiet(detail::open(cc, false));
        return smooth_to(&f("u-detail"), false);
    }
    let m = e.mouse();
    let last = S_.with_borrow(|s| s.last.clone());
    if m.shift_key() && !last.is_empty() {
        let l: Vec<String> = c.up(".u-cards").map(|p| p.qa("[data-cc]").iter().map(|x| x.data("cc")).collect()).unwrap_or_default();
        let at = |cc: &str| l.iter().position(|x| x == cc);
        if let (Some(a), Some(b)) = (at(&last), at(&cc)) {
            S_.with_borrow_mut(|s| {
                for x in &l[a.min(b)..=a.max(b)] {
                    if !s.sel.contains(x) {
                        s.sel.push(x.clone())
                    }
                }
            });
        }
    } else if m.ctrl_key() || m.meta_key() {
        S_.with_borrow_mut(|s| flip(&mut s.sel, &cc));
    } else {
        S_.with_borrow_mut(|s| s.last = cc.clone());
        return toggle(cc);
    }
    S_.with_borrow_mut(|s| s.last = cc);
    mark_sel();
}

/// A click: open ↔ ban (a shadowed or challenged country is opened); applied at once.
fn toggle(cc: String) {
    let (to, locked) = S_.with_borrow(|s| {
        let st = s.item(&cc).map_or("open", |r| r.g("state").s());
        (if s.state_of(&cc, st) == "open" { "deny" } else { "open" }, s.locked(&cc))
    });
    if to == "deny" && locked {
        return toast_err(&tx!("rules.cty.locked_one", v = cc_name(&cc)));
    }
    spawn(apply(vec![cc], to.into(), true));
}

async fn undo(k: String) {
    let Some(u) = S_.with_borrow_mut(|s| {
        let host = s.host.clone();
        s.undo(&k).take_if(|u| u.host == host)
    }) else {
        return;
    };
    let mut by: Vec<(String, Vec<String>)> = vec![];
    for (cc, st) in u.back {
        match by.iter_mut().find(|x| x.0 == st) {
            Some(x) => x.1.push(cc),
            None => by.push((st, vec![cc])),
        }
    }
    for (st, ccs) in by {
        apply(ccs, st, false).await
    }
    render_undo();
}

/// The error list of an answer as an error.
fn checked(r: Value) -> Res {
    let l = r.g("errors").arr();
    if l.is_empty() { Ok(r) } else { Err(fail(list(r.g("errors"), "; "))) }
}
/// Sets the countries at once; the board shows it before the server has answered.
async fn apply(ccs: Vec<String>, to: String, remember: bool) {
    let (prev, back, b, host) = S_.with_borrow_mut(|s| {
        s.pend.retain(|p| !ccs.contains(&p.0));
        let prev: Vec<(String, String)> = s.items().iter().map(|r| (r.g("cc").text(), r.g("state").text())).filter(|r| ccs.contains(&r.0)).collect();
        let back: Vec<(String, String)> = ccs
            .iter()
            .map(|cc| {
                let st = s.opt.get(cc).map(|o| &o.0).or_else(|| prev.iter().find(|p| p.0 == *cc).map(|p| &p.1)).map_or("open", |s| base(s));
                (cc.clone(), st.to_string())
            })
            .filter(|x| x.1 != to)
            .collect();
        for cc in &ccs {
            s.opt.insert(cc.clone(), (to.clone(), now_ms() + 15000.0));
        }
        s.apply_opt();
        (prev, back, json!({ "ccs": ccs, "state": to, "host": s.host, "duration": s.dur, "note": s.note }), s.host.clone())
    });
    render();
    if let Err(e) = post("/api/countries/set", &b).await.and_then(checked) {
        S_.with_borrow_mut(|s| {
            for cc in &ccs {
                s.opt.remove(cc);
            }
            if let Some(Value::Array(l)) = s.d.get_mut("items").filter(|_| s.host == host) {
                for r in l {
                    if let Some(p) = prev.iter().find(|p| p.0 == r.g("cc").s()) {
                        r["state"] = p.1.as_str().into();
                    }
                }
            }
        });
        render();
        return toast_err(&e.message);
    }
    let v = if let [cc] = ccs.as_slice() { cc_name(cc) } else { tx!("rules.cty.n_cc", n = ccs.len()) };
    toast(&h![tx!(&format!("rules.cty.did.{to}"), v = v), when(!host.is_empty(), || h![" · ", host])]);
    if remember && !back.is_empty() && matches!(to.as_str(), "deny" | "open") {
        S_.with_borrow_mut(|s| *s.undo(&to) = Some(Undo { host, back }));
    }
    render_undo();
    quiet(load_board());
}

/// Puts a change on the waiting list.
fn move_to(ccs: Vec<String>, to: &str) {
    let skipped = S_.with_borrow_mut(|s| {
        if !s.host.is_empty() && to == "chal" {
            return None;
        }
        let mut skipped = 0;
        for cc in ccs {
            if blocks(to) && s.locked(&cc) {
                skipped += 1;
                continue;
            }
            let same = s.item(&cc).map_or("open", |r| base(r.g("state").s())) == to;
            match s.pend.iter().position(|p| p.0 == cc) {
                Some(i) if same => {
                    s.pend.remove(i);
                }
                Some(i) => s.pend[i].1 = to.into(),
                None if !same => s.pend.push((cc, to.into())),
                None => {}
            }
        }
        s.sel.clear();
        Some(skipped)
    });
    match skipped {
        None => return toast_err(&t("rules.cty.no_site_chal")),
        Some(0) => {}
        Some(n) => toast_err(&tx!("rules.cty.skipped", n = n)),
    }
    render();
}

async fn open_all(col: String) {
    let ccs: Vec<String> = f("u-body").qa(&format!(".u-col[data-col=\"{col}\"] [data-cc]")).iter().map(|c| c.data("cc")).collect();
    if ccs.is_empty() {
        return;
    }
    let l = if col == "shadow" { t("rules.cty.shadow") } else { board::col_name(&col) };
    let host = S_.with_borrow(|s| s.host.clone());
    let names = joined(ccs.iter().take(40), ", ", |c| cc_name(c));
    let body = h![
        "<p>", esc(names), pick(ccs.len() > 40, " …"), "</p><p class=\"mut small\">", if host.is_empty() { t("rules.cty.open_global") } else { tx!("rules.cty.open_site", host = esc(&host)) }, "</p>"
    ];
    if confirm_box(&tx!("rules.cty.open_q", col = l, n = ccs.len()), &body, &t("rules.cty.open_ok"), false).await {
        apply(ccs, "open".into(), true).await
    }
}
/// Bans every country except the chosen and the locked ones.
async fn inverse() {
    if S_.with_borrow(|s| s.sel.is_empty()) {
        return toast_err(&t("rules.cty.inv_first"));
    }
    let (keep, ban) = S_.with_borrow(|s| {
        let mut keep = s.sel.clone();
        let mut ban: Vec<String> = vec![];
        for cc in s.d.g("locked").arr() {
            if !keep.iter().any(|k| k == cc.s()) {
                keep.push(cc.text())
            }
        }
        for cc in s.d.g("groups").entries().into_iter().flat_map(|g| g.1.arr()).chain(s.items().iter().map(|r| r.g("cc"))) {
            if !keep.iter().chain(&ban).any(|k| k == cc.s()) {
                ban.push(cc.text())
            }
        }
        (keep.len(), ban)
    });
    let body = h!["<p>", tx!("rules.cty.inv_body", keep = keep, ban = ban.len()), "</p>"];
    if confirm_box(&t("rules.cty.inv_title"), &body, &t("rules.cty.inv_ok"), false).await {
        move_to(ban, "deny")
    }
}

fn on_pend(b: &HtmlElement) {
    if b.data("pc") == "clear" {
        S_.with_borrow_mut(|s| s.pend.clear());
        return render();
    }
    b.disable(true);
    quiet(async {
        let (n, jobs) = S_.with_borrow(|s| {
            let jobs: Vec<Value> = board_states()
                .into_iter()
                .filter_map(|to| {
                    let ccs: Vec<&str> = s.pend.iter().filter(|p| p.1 == to).map(|p| p.0.as_str()).collect();
                    (!ccs.is_empty()).then(|| json!({ "ccs": ccs, "state": to, "host": s.host, "duration": s.dur, "note": s.note }))
                })
                .collect();
            (s.pend.len(), jobs)
        });
        let mut errs = vec![];
        for b in &jobs {
            match post("/api/countries/set", b).await {
                Ok(r) => errs.extend(r.g("errors").arr().iter().map(Jx::text)),
                Err(e) => errs.push(e.message),
            }
        }
        if errs.is_empty() {
            toast(&tx!("rules.cty.updated", n = n))
        } else {
            toast_err(&tx!("rules.cty.some_failed", v = errs[..errs.len().min(4)].join("; ")))
        }
        S_.with_borrow_mut(|s| {
            s.pend.clear();
            s.note.clear();
        });
        load_board().await
    });
}
fn board_states() -> [&'static str; 4] {
    ["open", "shadow", "chal", "deny"]
}
