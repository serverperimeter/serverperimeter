//! Markup of the screen.
use super::filter::{view_hint, view_label, ACTS, HIDES, METHODS, METHOD_MISC, STS, VIEW_IDS};
use super::state::St;
use crate::prelude::*;

const PRESETS: [(&str, &str); 6] =
    [("st:5xx", "live.preset.only5xx"), ("ms>2000", "live.preset.slow"), ("method:POST", "POST"), ("sus:tarama", "live.preset.scan"), ("sus:\"boş UA\"", "live.preset.empty_ua"), ("new:1", "live.preset.new_ips")];
const SEP: &str = "<span class=\"lv-csep\" aria-hidden=\"true\"></span>";

pub(crate) fn chip(key: &str, v: &str, tip: &str, label: &str) -> String {
    format!("<button type=\"button\" class=\"lv-chip\" data-{key}=\"{}\" title=\"{}\">{}</button>", esc(v), esc(tip), esc(label))
}
fn filters(s: &St) -> String {
    let opts = ACTS.map(|(v, l)| format!("<option value=\"{v}\">{}</option>", t(l))).concat();
    let hides: String = HIDES
        .iter()
        .enumerate()
        .map(|(i, (id, _, n))| {
            let on = if s.f.hide[i] { " checked" } else { "" };
            format!("<label class=\"chk\" title=\"{}\"><input type=\"checkbox\" id=\"{id}\"{on}> {}</label>", te(&format!("live.hide.{n}_tip")), t(&format!("live.hide.{n}")))
        })
        .collect();
    let nets = crate::pro::facts::net_chips(SEP);
    let methods = METHODS.map(|m| chip("m", m, m, m)).concat() + &chip("m", METHOD_MISC, &t("live.chips.method_misc_tip"), &t("live.chips.method_misc")) + &chip("m", "", &t("live.chips.method_clear"), &t("common.all"));
    format!(
        r#"<div class="lv-chips lv-fbox" id="l-fbox" hidden>
      <span class="lv-cg">
        <select class="in sm" id="l-act" aria-label="{a_act}">{opts}</select>
        <select class="in sm" id="l-banst" aria-label="{a_ban}" title="{ban_tip}"><option value="">{b_all}</option><option value="only">{b_only}</option><option value="hide">{b_hide}</option></select>
      </span>
      {SEP}
      <span class="lv-cg">{hides}</span>
      {nets}
      {SEP}
      <span class="lbl" title="{m_tip}">{m}</span>
      <span class="lv-cg" id="l-meth">{methods}</span>
    </div>"#,
        a_act = t("live.head.action"),
        a_ban = t("live.head.banst"),
        ban_tip = t("live.head.banst_tip"),
        b_all = t("live.head.banst_all"),
        b_only = t("live.head.banst_only"),
        b_hide = t("live.head.banst_hide"),
        m_tip = t("live.chips.method_tip"),
        m = t("live.chips.method"),
    )
}
fn head() -> String {
    let sts = STS.map(|(v, l)| format!("<button type=\"button\" data-v=\"{v}\">{}</button>", t(l))).concat();
    format!(
        r#"<div class="ph wrap lv-head">
      <h3>{title}</h3>
      <button type="button" class="btn" id="l-pause" aria-pressed="false">{pause}</button>
      <div class="lv-qwrap">
        <input class="in mono" id="l-q" type="search" placeholder="{ph}" spellcheck="false" autocomplete="off" autocapitalize="off" aria-label="{query}" aria-describedby="l-qerr">
        <button type="button" class="lv-qclr" id="l-qclr" title="{clr_tip}" aria-label="{clr}">✕</button>
        <button type="button" class="lv-qhelp" id="l-qhelp" aria-haspopup="dialog" aria-expanded="false" title="{lang}">?</button>
        <span class="lv-qerr" id="l-qerr" role="status" aria-live="polite" hidden></span>
      </div>
      <div class="seg sm" id="l-st" role="group" aria-label="{status}">{sts}</div>
      <button type="button" class="btn" id="l-hosts" aria-haspopup="dialog" aria-expanded="false">{hosts}</button>
      <span class="sp"></span>
      <span class="lv-alert" id="l-alert" role="status" aria-live="polite" hidden></span>
      <span class="sub" id="l-info"></span>
    </div>"#,
        title = t("live.title"),
        pause = t("live.head.pause"),
        ph = t("live.head.q_ph"),
        query = t("live.head.query"),
        clr_tip = t("live.head.clear_q_tip"),
        clr = t("live.head.clear_q"),
        lang = t("live.head.query_lang"),
        status = t("live.head.status"),
        hosts = t("live.head.host_all"),
    )
}
fn tools(w: bool) -> String {
    let views = VIEW_IDS.map(|v| format!("<button type=\"button\" data-v=\"{v}\" title=\"{}\">{}</button>", esc(view_hint(v)), view_label(v))).concat();
    let emg = if w { format!("<button type=\"button\" class=\"btn warn\" id=\"l-emgbtn\" title=\"{}\">{}</button>", te("liverow.emg.tip"), t("liverow.emg.button")) } else { String::new() };
    format!(
        r#"<div class="lv-tools">
      <span class="seg sm" id="l-view" role="group" aria-label="{view}">{views}</span>
      <button type="button" class="btn" id="l-filters" aria-expanded="false" aria-controls="l-fbox"></button>
      <button type="button" class="btn" id="l-group" aria-pressed="false" title="{g_tip}">{group}</button>
      <button type="button" class="btn" id="l-fold" aria-pressed="false" title="{f_tip}">{fold}</button>
      <span class="sp"></span>
      <button type="button" class="btn warn" id="l-rec" hidden></button>
      <button type="button" class="btn" id="l-replay" aria-haspopup="dialog" aria-expanded="false">{marks}</button>
      {emg}
      <button type="button" class="btn" id="l-more" aria-haspopup="menu" aria-expanded="false">{more}</button>
    </div>"#,
        view = te("liverow.view.label"),
        g_tip = te("live.tool.group_tip"),
        group = t("live.tool.group"),
        f_tip = te("liverow.fold.tip"),
        fold = t("liverow.fold.label"),
        marks = t("liverow.mark.menu"),
        more = t("liverow.more.label"),
    )
}
fn replay() -> String {
    format!(
        r#"<div class="lv-replay" id="l-rp" hidden>
      <b>{title}</b>
      <button type="button" class="btn xs" id="l-rp-play">{pause}</button>
      <span class="seg sm" id="l-rp-speed" role="group" aria-label="{speed}"><button type="button" data-v="1">1×</button><button type="button" data-v="4">4×</button><button type="button" data-v="16">16×</button></span>
      <input type="range" class="lv-rp-pos" id="l-rp-pos" min="0" max="1000" step="1" value="0" aria-label="{pos}">
      <span class="mono" id="l-rp-time">—</span>
      <span class="sub" id="l-rp-info"></span>
      <button type="button" class="btn xs pri" id="l-rp-exit">{exit}</button>
    </div>"#,
        title = t("live.replay.title"),
        pause = t("live.replay.pause"),
        speed = t("live.replay.speed"),
        pos = t("live.replay.pos"),
        exit = t("live.replay.exit"),
    )
}

pub fn html(s: &St) -> String {
    let w = crate::shell::can_write();
    let only = |x: String| if w { x } else { String::new() };
    let presets = PRESETS.map(|(q, l)| format!("<button type=\"button\" class=\"lv-chip\" data-pre=\"{0}\" aria-pressed=\"false\" title=\"{0}\">{1}</button>", esc(q), te(l))).concat();
    format!(
        r#"
  <div id="l-flow"></div>
  <div class="panel log-panel lv-panel" id="l-panel">
    {head}
    <div class="lv-samp" id="l-samp" hidden><b></b> <span>{samp}</span></div>
    <div class="lv-emgs" id="l-emg" role="region" aria-label="{emg}" hidden></div>
    {tools}
    {filters}
    <div class="lv-chips">
      <span class="lbl">{l_pre}</span>
      <span class="lv-cg" id="l-pre">{presets}</span>
      {SEP}
      <span class="lbl">{l_saved}</span>
      <span class="lv-cg" id="l-saved"></span>
      <button type="button" class="btn xs" id="l-save">{save}</button>
      {watch}
    </div>
    <div class="lv-chips lv-rise" id="l-rise" hidden></div>
    <div id="l-tables"></div>
    {replay}
    <div class="lv-bulk">
      <span class="sub" id="l-seln">{none}</span>
      {ban_sel}
      <button type="button" class="btn xs ghost" id="l-selclr" disabled>{sel_clr}</button>
      <span class="sp"></span>
      <span class="sub lv-hint">{hint}</span>
      {ban_all}
    </div>
    <div class="lv-qbars" id="l-qbars"></div>
    <div class="lv-pins" id="l-pins" role="region" aria-label="{pins}" hidden></div>
    <div class="lv-split" id="l-split">
      <div class="log-wrap lv-wrap" id="l-wrap" tabindex="0" role="region" aria-label="{region}">
        <table class="tbl log lv-tbl{comfy}" id="l-tbl"><thead></thead><tbody></tbody></table>
      </div>
      <aside class="lv-side" id="l-side" aria-label="{side}" hidden></aside>
    </div>
  </div>"#,
        head = head(),
        samp = t("liverow.samp.why"),
        emg = te("liverow.emg.title"),
        tools = tools(w),
        filters = filters(s),
        l_pre = t("live.chips.presets"),
        l_saved = t("live.chips.saved"),
        save = t("live.chips.save"),
        watch = only(format!("<button type=\"button\" class=\"btn xs\" id=\"l-watch\" title=\"{}\">{}</button>", t("live.chips.watch_tip"), t("live.chips.watch"))),
        replay = replay(),
        none = t("live.sel.none"),
        ban_sel = only(format!("<button type=\"button\" class=\"btn xs danger\" id=\"l-bansel\" disabled>{}</button>", t("live.sel.ban"))),
        sel_clr = t("live.sel.clear"),
        hint = t("live.sel.hint"),
        ban_all = only(format!("<button type=\"button\" class=\"btn xs danger\" id=\"l-banall\">{}</button>", t("live.sel.ban_visible"))),
        pins = te("liverow.pin.title"),
        region = te("liverow.keys.region"),
        comfy = if s.comfy { " lv-comfy" } else { "" },
        side = te("liverow.side.title"),
    )
}
