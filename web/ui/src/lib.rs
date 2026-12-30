//! The whole interface of the panel, compiled into one WASM file.
pub mod core;
pub mod dom;
pub mod i18n;
pub mod gl;
pub mod ip;
pub mod json;
pub mod live;
/// The paid modules. Their source is not part of this repository; without it `open.rs` stands in: nothing is added.
#[cfg(feature = "pro")]
#[path = "../../../pro/ui/mod.rs"]
pub mod pro;
#[cfg(not(feature = "pro"))]
#[path = "open.rs"]
pub mod pro;
pub mod screens;
pub mod server;
pub mod shell;
pub mod tab;
pub mod threat;
pub mod ua;
pub mod util;
pub mod viz;
pub mod ws;

/// What nearly every screen needs: `use crate::prelude::*;`
pub mod prelude {
    pub use crate::core::*;
    pub use crate::dom::*;
    pub use crate::i18n::{lang, locale, t, tf};
    pub use crate::json::{json, Jx, Value};
    pub use crate::tab::{Job, Tab};
    pub use crate::util::*;
    pub use std::cell::{Cell, RefCell};
    pub use std::rc::Rc;
    pub use wasm_bindgen::{JsCast, JsValue};
}

use wasm_bindgen::prelude::wasm_bindgen;

#[wasm_bindgen(start)]
pub fn start() {
    std::panic::set_hook(Box::new(|i| dom::log_err(&i.to_string().into())));
    dom::spawn(async {
        i18n::init().await;
        use dom::ElExt;
        match dom::body().data("page").as_str() {
            "app" => shell::start_app(),
            "ip" => ip::start_page(),
            "setup" => shell::start_setup(),
            _ => {}
        }
    });
}
