//! Frame of the panel, settings, simple mode, setup.
use crate::dom::HtmlElement;
use crate::json::Value;

pub(crate) mod kit;
mod app;
mod countries;
mod drawer;
mod frame;
mod gmode;
mod palette;
mod pulse;
mod server_tab;
pub(crate) mod settings;
mod setup;
pub(crate) mod simple;
mod tsort;

pub(crate) use server_tab::SelfRequests;
pub(crate) use settings::Settings;
pub(crate) use simple::{Blocked, Site, Sites, Status};

/// Tab title in the panel's language.
pub fn tab_title(id: &str) -> String {
    crate::i18n::t(&format!("shell.tab.{id}"))
}
/// "simple" or "advanced"
pub fn mode() -> String {
    frame::mode()
}
pub fn is_admin() -> bool {
    kit::role() == "admin"
}
pub fn can_write() -> bool {
    kit::role() != "viewer"
}
pub fn open_asn(asn: &str) {
    drawer::open_asn(asn)
}
/// Click-to-sort for every plain .tbl inside `root` (tsort.js).
pub fn enable_sort(root: &HtmlElement) {
    tsort::enable_sort(root)
}
/// settings/sites.js noSites(): markup shown while no site is known; "" when there are some.
pub async fn no_sites() -> String {
    settings::no_sites().await
}
/// settings/audit.js
pub fn can_undo(it: &Value) -> bool {
    settings::can_undo(it)
}
pub fn phrase(action: &str, payload: &Value) -> String {
    settings::phrase(action, payload)
}
/// countries.js: (lat, lon) centre of a country, code in capitals
pub fn country_center(cc: &str) -> Option<(f64, f64)> {
    countries::center(cc)
}
/// countries.js: code of a country of the world atlas (its numeric id; "Kosovo" by name).
pub fn country_of_atlas(id: &str) -> Option<&'static str> {
    countries::of_atlas(id)
}
/// The setup wizard (setup.js), page "setup".
pub fn start_setup() {
    setup::start()
}
/// The panel (app.js), page "app".
pub fn start_app() {
    app::start()
}
