//! What a screen has to offer. Screens are unit structs; their state lives in `thread_local!`.
use crate::core::Res;
use crate::dom::HtmlElement;
use crate::json::Value;
use std::pin::Pin;

pub type Job = Pin<Box<dyn Future<Output = Res<()>>>>;

pub trait Tab {
    /// Builds the screen inside `el`; called once, before the first `show`.
    fn init(&self, el: &HtmlElement);
    fn show(&self) {}
    fn hide(&self) {}
    /// Reads the data and draws. `None`: nothing to read. `Some(Box::pin(async move { … Ok(()) }))`
    fn refresh(&self, _force: bool) -> Option<Job> {
        None
    }
    /// Parameters of the address (`#tab?a=1`) or of `go(tab, params)`: an object with text values.
    fn params(&self, _p: &Value) {}
    fn resize(&self) {}
    /// The global window (`state().m`) changed; `refresh` follows.
    fn on_window(&self) {}
    /// Milliseconds between two refreshes; 0 = never.
    fn interval(&self) -> i32 {
        0
    }
}
/// A tab that is not ported yet.
pub struct Empty;
impl Tab for Empty {
    fn init(&self, _: &HtmlElement) {}
}
