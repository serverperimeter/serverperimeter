//! Every screen of the panel, in the order of the menu: the one place where screens are registered. The paid modules add
//! theirs (`pro::SCREENS`), each behind the screen it names.
use crate::tab::Tab;
use crate::{ip, live, pro, server, shell, threat, ua, viz};

#[derive(Clone, Copy)]
pub struct Screen {
    /// Address (`#id`), name of its container (`#tab-id`) and of its title (`shell.tab.id`).
    pub id: &'static str,
    pub tab: &'static dyn Tab,
    /// Groups of the menu it stands in; none: only links open it.
    menu: &'static [&'static str],
}
pub const fn screen(id: &'static str, tab: &'static dyn Tab, menu: &'static [&'static str]) -> Screen {
    Screen { id, tab, menu }
}
impl Screen {
    /// Open to an account that is limited to some sites.
    pub fn simple(&self) -> bool {
        self.id == "site" || self.menu.contains(&SIMPLE)
    }
}

/// Simple mode: a few screens in plain words. Advanced screens still open by address (links of IP profiles need that).
const SIMPLE: &str = "simple";
/// Groups of advanced mode in menu order; every screen is in one at most.
const GROUPS: [&str; 6] = ["status", "threats", "rules", "bots", "server", "settings"];

const OPEN: &[Screen] = &[
    screen("ozet", &shell::Status, &[SIMPLE]),
    screen("engel", &shell::Blocked, &[SIMPLE]),
    screen("siteler", &shell::Sites, &[SIMPLE]),
    screen("site", &shell::Site, &[]),
    screen("genel", &viz::Genel, &["status"]),
    screen("trafik", &viz::Trafik, &["status"]),
    screen("cografya", &threat::Geo, &["status"]),
    screen("canli", &live::Live, &["status"]),
    screen("gecmis", &ip::Search, &["status"]),
    screen("engellenen", &threat::Blocked, &["threats"]),
    screen("kurallar", &server::Kurallar, &["rules"]),
    screen("beyaz", &server::Beyaz, &["rules"]),
    screen("sira", &server::Sira, &["rules"]),
    screen("ulke", &server::Ulke, &["rules"]),
    screen("urlguard", &server::UrlGuard, &["rules"]),
    screen("botlar", &ua::Bots, &["bots"]),
    screen("ua", &ua::Agents, &["bots"]),
    screen("operasyon", &server::Operasyon, &["server"]),
    screen("sunucu", &shell::SelfRequests, &["server"]),
    screen("ayarlar", &shell::Settings, &["settings", SIMPLE]),
];

/// `open` with every entry of `more` behind the one it names.
pub fn merged<T: Copy>(open: &[T], more: &[(&str, T)], id: impl Fn(&T) -> &'static str) -> Vec<T> {
    let mut l = open.to_vec();
    for (after, x) in more {
        let at = l.iter().position(|y| id(y) == *after).map_or(l.len(), |i| i + 1);
        l.insert(at, *x)
    }
    l
}
pub fn all() -> Vec<Screen> {
    merged(OPEN, pro::SCREENS, |s| s.id)
}
/// A group of the menu and its screens.
pub type Menu = (&'static str, Vec<&'static str>);
pub fn menu(simple: bool) -> Vec<Menu> {
    let l = all();
    let groups: &[&'static str] = if simple { &[SIMPLE] } else { &GROUPS };
    groups.iter().map(|g| (*g, l.iter().filter(|s| s.menu.contains(g)).map(|s| s.id).collect())).collect()
}
/// The screen exists in this page: not every build, plugin and account has all of them.
pub fn there(id: &str) -> bool {
    crate::dom::find(&format!("#tab-{id}")).is_some()
}
