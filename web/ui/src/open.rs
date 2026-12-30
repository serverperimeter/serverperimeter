//! Stands in for the paid modules in the open build (lib.rs, feature `pro`): the same names, nothing behind them. Their
//! screens do not exist, and the free screens leave out what belongs to them.
use crate::prelude::*;
use crate::screens::Screen;
use crate::shell::settings::Section;

pub const SCREENS: &[(&str, Screen)] = &[];
pub(crate) const SECTIONS: &[(&str, &dyn Section)] = &[];

/// Nothing is locked: what is not licensed is not there.
pub mod licence {
    use super::*;
    pub async fn load_licence() {}
    pub fn refusal(_path: &str) -> Option<ApiError> {
        None
    }
    pub fn locked(_tab: &str) -> Option<String> {
        None
    }
    pub fn note(_bx: &HtmlElement, _msg: Option<&str>) {}
}

/// Facts about the addresses of the live log: kind of network, AbuseIPDB score.
pub mod facts {
    use super::*;
    use crate::live::state::Col;
    pub const COLS: [(&str, Col, &str); 0] = [];
    pub fn cell(_c: &str, _e: &Value) -> String {
        "<td></td>".into()
    }
    pub fn repaint(_kind: &str, _tr: &HtmlElement, _e: &Value) {}
    pub fn sort_key(_c: &str, _ip: &str) -> Option<f64> {
        None
    }
    pub fn net_fits(_nets: &[String], _e: &Value) -> bool {
        true
    }
    pub fn net_name(k: &str) -> String {
        k.into()
    }
    pub fn net_chips(_sep: &str) -> String {
        String::new()
    }
    pub fn card(_ip: &str) -> (String, Vec<(String, String)>) {
        Default::default()
    }
    pub async fn ask(_ip: String, _asn: String) {}
    pub async fn poll_abuse(_ips: Vec<String>) {}
    pub fn abuse_score(_ip: &str) -> Option<f64> {
        None
    }
}

/// Measuring a rule from the live log.
pub mod sim {
    use super::*;
    pub fn can() -> bool {
        false
    }
    pub fn preview(_e: &Rc<Value>, _asn: bool) {}
    pub fn bulk_html() -> String {
        String::new()
    }
    pub fn bulk_wire(_dlg: &HtmlElement, _what: impl Fn() -> (Vec<String>, &'static str) + 'static, _busy: impl Fn() -> bool + 'static) {}
}

/// Simple mode: suggested rules, today against yesterday, the measured effect of a rule.
pub mod simple {
    use super::*;
    pub const MEASURED: bool = false;
    pub async fn effect(_rule: &Value, _est: &Value) -> String {
        String::new()
    }
    pub struct Extras {
        pub waiting: usize,
        pub compare: Option<String>,
    }
    pub async fn extras() -> Extras {
        Extras { waiting: 0, compare: None }
    }
    pub fn today_panel() -> String {
        String::new()
    }
    pub fn site_panel() -> String {
        String::new()
    }
    pub async fn load_site() -> Option<Value> {
        None
    }
    pub fn paint_site(_root: &HtmlElement, _site: &str, _d: Option<Value>) {}
    pub fn site_click(_e: &Event) {}
}

/// The page of an address: threshold alerts, cases, AbuseIPDB, threat lists.
pub mod ip {
    use super::*;
    pub async fn load() {}
    pub fn act(_a: &str) {}
    pub fn open_case(_id: String) {}
    pub fn add_links(_l: &mut Vec<(String, String)>, _p: &Value) {}
    pub fn follow_up() -> String {
        String::new()
    }
    pub fn conv_button() -> String {
        String::new()
    }
    pub fn abuse(_p: &Value, _mail: &str) -> String {
        String::new()
    }
    pub fn past(_what: &str, _h: &Value) -> String {
        String::new()
    }
    pub fn feeds(_p: &Value) -> String {
        String::new()
    }
    pub fn feed_line(_p: &Value) -> String {
        String::new()
    }
}
