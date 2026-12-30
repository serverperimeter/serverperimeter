//! Many addresses at once: doubles, covered and protected ones are left out, verified bots unless the reader wants them.
use super::{actions, is_true, tn};
use crate::prelude::*;
use crate::pro;
use std::collections::HashSet;

#[derive(Clone, Default)]
pub struct Pick {
    pub ip: String,
    pub asn: String,
    /// A verified crawler.
    pub bv: bool,
}
impl Pick {
    pub fn of(e: &Value) -> Pick {
        Pick { ip: e.g("ip").text(), asn: e.g("asn").text(), bv: is_true(e.g("bv")) }
    }
}
struct Job {
    dlg: HtmlElement,
    cand: Vec<Pick>,
    skip: String,
    challenge: Cell<bool>,
    running: Cell<bool>,
    stop: Cell<bool>,
}
impl Job {
    fn part(&self, sel: &str) -> HtmlElement {
        self.dlg.must(sel)
    }
    fn skip_bots(&self) -> bool {
        self.part("[data-f=\"bots\"]").checked()
    }
    fn todo(&self) -> Vec<&Pick> {
        let skip = self.skip_bots();
        self.cand.iter().filter(|p| !(skip && p.bv)).collect()
    }
    fn action(&self) -> &'static str {
        if self.challenge.get() { "challenge" } else { "deny" }
    }
    fn paint(&self) {
        let (l, skip, chal) = (self.todo(), self.skip_bots(), self.challenge.get());
        let left = self.cand.len() - l.len();
        self.part("[data-w]").html(&tn("live.bulk.will_ban", l.len()));
        self.part("[data-nb]").txt(&if left > 0 { format!(" · {}", tn("live.bulk.bots", left)) } else { String::new() });
        let mut ips = l.iter().take(40).map(|x| x.ip.as_str()).collect::<Vec<_>>().join("  ");
        if l.len() > 40 {
            ips += &format!("  … +{}", fmt(l.len() - 40));
        }
        self.part("[data-list]").txt(&ips);
        let ok = self.part("[data-ok]");
        ok.txt(&tn(if chal { "live.bulk.do_chal" } else { "live.bulk.do_ban" }, l.len()));
        ok.set_class_name(if chal { "btn warn" } else { "btn danger" });
        ok.disable(l.is_empty());
        let (bw, bots) = (self.part("[data-bw]"), self.cand.iter().filter(|x| x.bv).count());
        bw.hide(bots == 0);
        bw.txt(&if bots == 0 { String::new() } else { tn(if skip { "liverow.bulk.bots_skipped" } else { "liverow.bulk.bots_hit" }, bots) });
        bw.cls("bad", !skip);
        for b in self.dlg.qa("[data-seg] button") {
            b.cls("on", b.data("v") == self.action())
        }
    }
}

pub fn bulk_ban(list: Vec<Pick>, title: &str) {
    let (mut seen, mut cand, mut cov, mut prot) = (HashSet::new(), vec![], 0, 0);
    for p in list {
        if p.ip.is_empty() || !seen.insert(p.ip.clone()) {
            continue;
        }
        if actions::is_protected(&p.ip, &p.asn) {
            prot += 1
        } else if ip_covered(&p.ip) {
            cov += 1
        } else {
            cand.push(p)
        }
    }
    let skip = tf("live.bulk.skip", &[("cov", &fmt(cov)), ("prot", &fmt(prot))]);
    if cand.is_empty() {
        return toast_err(&tf("live.bulk.nothing", &[("skip", &skip)]));
    }
    let sim_part = pro::sim::bulk_html();
    let html = format!(
        r#"<h4>{title}</h4>
    <div class="dlg-body">
      <p><span data-w></span> <span class="mut">{skipped}<span data-nb></span></span></p>
      <div class="lv-iplist mono" data-list></div>
      <div class="warnline" data-bw hidden></div>
      {sim_part}
    </div>
    <div class="frm">
      <label>{l_act}</label>
      <div class="seg sm" data-seg><button type="button" data-v="deny">{deny}</button><button type="button" data-v="challenge">Challenge</button></div>
      <label for="lv-bdur">{l_dur}</label>
      <select class="in" id="lv-bdur">{durs}</select>
      <span></span>
      <label class="chk"><input type="checkbox" data-f="bots" checked> {bots}</label>
    </div>
    <div class="lv-prog" hidden><progress max="1" value="0"></progress><span data-pt></span></div>
    <div class="dlg-err" hidden></div>
    <div class="dlg-foot">
      <button type="button" class="btn ghost" data-stop>{cancel}</button>
      <button type="button" class="btn danger" data-ok></button>
    </div>"#,
        title = esc(title),
        skipped = tf("live.bulk.skipped", &[("v", &skip)]),
        l_act = t("live.bulk.action"),
        deny = t("live.bulk.deny"),
        l_dur = t("live.bulk.duration"),
        durs = dur_options(&state().dur),
        bots = t("live.bulk.skip_bots"),
        cancel = t("common.cancel"),
    );
    // closing the dialog in any way stops a run
    let shut: Rc<RefCell<Option<Rc<Job>>>> = Rc::default();
    let s2 = shut.clone();
    let m = open_modal_with(&html, "", move || {
        if let Some(j) = s2.borrow_mut().take() {
            j.stop.set(true)
        }
    });
    let j = Rc::new(Job { dlg: m.dlg.clone(), cand, skip, challenge: Cell::new(false), running: Cell::new(false), stop: Cell::new(false) });
    *shut.borrow_mut() = Some(j.clone());
    j.paint();
    let k = j.clone();
    j.part("[data-seg]").on("click", move |e| {
        if let Some(b) = e.hit("button").filter(|_| !k.running.get()) {
            k.challenge.set(b.data("v") == "challenge");
            k.paint()
        }
    });
    let k = j.clone();
    j.part("[data-f=\"bots\"]").on("change", move |_| k.paint());
    let (k, busy) = (j.clone(), j.clone());
    pro::sim::bulk_wire(&m.dlg, move || (k.todo().iter().map(|x| x.ip.clone()).collect(), k.action()), move || busy.running.get());
    let (k, m2) = (j.clone(), m.clone());
    super::click(&m.dlg, "[data-stop]", move || if k.running.get() { k.stop.set(true) } else { m2.close() });
    let dlg = m.dlg.clone();
    super::click(&dlg, "[data-ok]", move || {
        if !j.todo().is_empty() && !j.running.replace(true) {
            spawn(run(j.clone(), m.clone()))
        }
    });
}
async fn run(j: Rc<Job>, m: Modal) {
    let list: Vec<String> = j.todo().iter().map(|x| x.ip.clone()).collect();
    let (action, dur) = (j.action(), j.part("#lv-bdur").val());
    for x in j.dlg.qa(".frm input, .frm select, [data-seg] button") {
        x.disable(true)
    }
    j.part("[data-ok]").disable(true);
    j.part("[data-stop]").txt(&t("live.bulk.stop"));
    j.part(".lv-prog").hide(false);
    let (bar, pt) = (j.part("progress"), j.part("[data-pt]"));
    bar.set("max", &list.len().to_string());
    let (mut done, mut fail, mut first) = (0, 0, String::new());
    for (i, ip) in list.iter().enumerate() {
        if j.stop.get() {
            break;
        }
        pt.txt(&format!("{} / {} · {ip}", fmt(i + 1), fmt(list.len())));
        match post_ok("/api/ban", &json!({ "kind": "ip", "value": ip, "action": action, "duration": dur, "note": "canlı log toplu" }), "live.bulk.rule_failed").await {
            Ok(_) => {
                done += 1;
                parse_cidr(ip).into_iter().for_each(add_pending)
            }
            Err(e) => {
                fail += 1;
                if first.is_empty() {
                    first = format!("{ip}: {e}")
                }
            }
        }
        bar.set("value", &(i + 1).to_string())
    }
    let stopped = j.stop.get();
    m.close();
    let mut text = tn(if action == "challenge" { "live.bulk.done_chal" } else { "live.bulk.done_ban" }, done);
    if fail > 0 {
        text += &format!(" · {}", tn("live.bulk.errors", fail));
    }
    let rest = list.len() - done - fail;
    if stopped && rest > 0 {
        text += &format!(" · {}", tf("live.bulk.stopped", &[("v", &fmt(rest))]));
    }
    text += &format!(" · {}", tf("live.bulk.done_skip", &[("v", &j.skip)]));
    toast_as(&text, if fail > 0 && done == 0 { "err" } else { "ok" });
    if !first.is_empty() {
        toast_err(&tf("live.bulk.first_err", &[("err", &first)]))
    }
    if done > 0 {
        set_defaults(Some(&dur), None);
        emit("banned", &json!({ "bulk": done, "action": action }))
    }
}
