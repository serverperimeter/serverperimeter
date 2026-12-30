//! Thin layer over web-sys: finding elements, listening, timers.
//!
//! Listeners are handed to the JS garbage collector (`into_js_value`): when a re-rendered element goes away, its closure
//! goes with it. NEVER use `Closure::forget` in a screen; it would leak on every render.
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
pub use web_sys::{
    Document, Element, Event, HtmlButtonElement, HtmlCanvasElement, HtmlDetailsElement, HtmlElement, HtmlInputElement, HtmlSelectElement, HtmlTextAreaElement, KeyboardEvent, MouseEvent, Window,
};

pub fn window() -> Window {
    web_sys::window().expect("window")
}
pub fn document() -> Document {
    window().document().expect("document")
}
pub fn body() -> HtmlElement {
    document().body().expect("body")
}
pub fn root() -> HtmlElement {
    document().document_element().expect("html").unchecked_into()
}
/// Epoch milliseconds.
pub fn now_ms() -> f64 {
    js_sys::Date::now()
}
pub fn spawn(f: impl Future<Output = ()> + 'static) {
    wasm_bindgen_futures::spawn_local(f)
}
pub fn log_err(v: &JsValue) {
    web_sys::console::error_1(v)
}

/// First match in the document. Panics when it is missing: only for elements the shell always builds.
pub fn el(sel: &str) -> HtmlElement {
    find(sel).unwrap_or_else(|| panic!("missing element {sel}"))
}
pub fn find(sel: &str) -> Option<HtmlElement> {
    document().query_selector(sel).ok().flatten().map(|e| e.unchecked_into())
}
pub fn find_all(sel: &str) -> Vec<HtmlElement> {
    list(document().query_selector_all(sel))
}
pub fn create(tag: &str, class: &str) -> HtmlElement {
    let e: HtmlElement = document().create_element(tag).expect("create element").unchecked_into();
    if !class.is_empty() {
        e.set_class_name(class);
    }
    e
}
fn list(l: Result<web_sys::NodeList, JsValue>) -> Vec<HtmlElement> {
    let Ok(l) = l else { return vec![] };
    (0..l.length()).filter_map(|i| l.get(i)).map(|n| n.unchecked_into()).collect()
}

/// Helpers on any element. SVG elements may be used through it too (every call is one that `Element` has,
/// except `val`, `checked`, `disable` and `focus_`, which need the matching form element).
pub trait ElExt: AsRef<Element> {
    fn e(&self) -> &Element {
        self.as_ref()
    }
    fn q(&self, sel: &str) -> Option<HtmlElement> {
        self.e().query_selector(sel).ok().flatten().map(|e| e.unchecked_into())
    }
    /// Like `q`, for markup this very function has just written.
    fn must(&self, sel: &str) -> HtmlElement {
        self.q(sel).unwrap_or_else(|| panic!("missing element {sel}"))
    }
    fn qa(&self, sel: &str) -> Vec<HtmlElement> {
        list(self.e().query_selector_all(sel))
    }
    fn up(&self, sel: &str) -> Option<HtmlElement> {
        self.e().closest(sel).ok().flatten().map(|e| e.unchecked_into())
    }
    fn is(&self, sel: &str) -> bool {
        self.e().matches(sel).unwrap_or(false)
    }
    fn html(&self, s: &str) {
        self.e().set_inner_html(s)
    }
    /// `insertAdjacentHTML`: beforebegin, afterbegin, beforeend, afterend.
    fn insert(&self, place: &str, s: &str) {
        let _ = self.e().insert_adjacent_html(place, s);
    }
    fn txt(&self, s: &str) {
        self.e().set_text_content(Some(s))
    }
    fn get_txt(&self) -> String {
        self.e().text_content().unwrap_or_default()
    }
    fn add(&self, child: &Element) {
        let _ = self.e().append_child(child);
    }
    fn cls(&self, name: &str, on: bool) {
        let _ = self.e().class_list().toggle_with_force(name, on);
    }
    fn has_cls(&self, name: &str) -> bool {
        self.e().class_list().contains(name)
    }
    fn attr(&self, k: &str) -> Option<String> {
        self.e().get_attribute(k)
    }
    fn set(&self, k: &str, v: &str) {
        let _ = self.e().set_attribute(k, v);
    }
    fn unset(&self, k: &str) {
        let _ = self.e().remove_attribute(k);
    }
    /// `dataset`; the key is written as in the markup: `data("server-ip")`. "" when missing.
    fn data(&self, k: &str) -> String {
        self.attr(&format!("data-{k}")).unwrap_or_default()
    }
    fn has_data(&self, k: &str) -> bool {
        self.e().has_attribute(&format!("data-{k}"))
    }
    fn set_data(&self, k: &str, v: &str) {
        self.set(&format!("data-{k}"), v)
    }
    fn hide(&self, on: bool) {
        if on {
            self.set("hidden", "")
        } else {
            self.unset("hidden")
        }
    }
    fn css(&self, k: &str, v: &str) {
        let _ = self.e().unchecked_ref::<HtmlElement>().style().set_property(k, v);
    }
    /// `value` of an input, select or textarea.
    fn val(&self) -> String {
        js_sys::Reflect::get(self.e(), &"value".into()).ok().and_then(|v| v.as_string()).unwrap_or_default()
    }
    fn set_val(&self, v: &str) {
        let _ = js_sys::Reflect::set(self.e(), &"value".into(), &v.into());
    }
    fn checked(&self) -> bool {
        self.e().unchecked_ref::<HtmlInputElement>().checked()
    }
    fn set_checked(&self, on: bool) {
        self.e().unchecked_ref::<HtmlInputElement>().set_checked(on)
    }
    fn disable(&self, on: bool) {
        let _ = js_sys::Reflect::set(self.e(), &"disabled".into(), &on.into());
    }
    fn disabled(&self) -> bool {
        js_sys::Reflect::get(self.e(), &"disabled".into()).is_ok_and(|v| v.is_truthy())
    }
    fn focus_(&self) {
        let _ = self.e().unchecked_ref::<HtmlElement>().focus();
    }
    /// Listens until the element is collected.
    fn on(&self, ev: &str, f: impl FnMut(Event) + 'static) {
        listen(self.e(), ev, f)
    }
}
impl<T: AsRef<Element>> ElExt for T {}

pub trait EvExt {
    fn target_el(&self) -> Option<HtmlElement>;
    /// `e.target.closest(sel)`
    fn hit(&self, sel: &str) -> Option<HtmlElement>;
    fn key(&self) -> String;
    fn mouse(&self) -> &MouseEvent;
    fn kbd(&self) -> &KeyboardEvent;
}
impl EvExt for Event {
    fn target_el(&self) -> Option<HtmlElement> {
        let n: web_sys::Node = self.target()?.dyn_into().ok()?;
        if n.node_type() == web_sys::Node::ELEMENT_NODE {
            Some(n.unchecked_into())
        } else {
            n.parent_element().map(|e| e.unchecked_into())
        }
    }
    fn hit(&self, sel: &str) -> Option<HtmlElement> {
        self.target_el()?.up(sel)
    }
    fn key(&self) -> String {
        self.dyn_ref::<KeyboardEvent>().map(|k| k.key()).unwrap_or_default()
    }
    fn mouse(&self) -> &MouseEvent {
        self.unchecked_ref()
    }
    fn kbd(&self) -> &KeyboardEvent {
        self.unchecked_ref()
    }
}

pub fn listen(target: &web_sys::EventTarget, ev: &str, f: impl FnMut(Event) + 'static) {
    let c = Closure::<dyn FnMut(Event)>::new(f).into_js_value();
    let _ = target.add_event_listener_with_callback(ev, c.unchecked_ref());
}

/// A listener that stops when `off` is called.
pub struct Listener {
    target: web_sys::EventTarget,
    ev: String,
    capture: bool,
    f: js_sys::Function,
}
impl Listener {
    pub fn new(target: &web_sys::EventTarget, ev: &str, capture: bool, f: impl FnMut(Event) + 'static) -> Self {
        let f: js_sys::Function = Closure::<dyn FnMut(Event)>::new(f).into_js_value().unchecked_into();
        let _ = target.add_event_listener_with_callback_and_bool(ev, &f, capture);
        Listener { target: target.clone(), ev: ev.into(), capture, f }
    }
    pub fn off(&self) {
        let _ = self.target.remove_event_listener_with_callback_and_bool(&self.ev, &self.f, self.capture);
    }
}

// ---------- timers ----------
/// A pending `setTimeout` slot: setting it again replaces the earlier one. Clones share the slot.
#[derive(Clone, Default)]
pub struct Timer(Rc<Cell<i32>>);
impl Timer {
    pub fn set(&self, ms: i32, f: impl FnOnce() + 'static) {
        self.clear();
        let slot = self.0.clone();
        let c = Closure::once_into_js(move || {
            slot.set(0);
            f()
        });
        self.0.set(window().set_timeout_with_callback_and_timeout_and_arguments_0(c.unchecked_ref(), ms).unwrap_or(0));
    }
    pub fn clear(&self) {
        let id = self.0.replace(0);
        if id != 0 {
            window().clear_timeout_with_handle(id);
        }
    }
    pub fn pending(&self) -> bool {
        self.0.get() != 0
    }
}
pub fn after(ms: i32, f: impl FnOnce() + 'static) {
    Timer::default().set(ms, f)
}
/// A `setInterval` slot; `set` replaces, `clear` stops. Clones share the slot.
#[derive(Clone, Default)]
pub struct Interval(Rc<Cell<i32>>);
impl Interval {
    pub fn set(&self, ms: i32, f: impl FnMut() + 'static) {
        self.clear();
        let c = Closure::<dyn FnMut()>::new(f).into_js_value();
        self.0.set(window().set_interval_with_callback_and_timeout_and_arguments_0(c.unchecked_ref(), ms).unwrap_or(0));
    }
    pub fn clear(&self) {
        let id = self.0.replace(0);
        if id != 0 {
            window().clear_interval_with_handle(id);
        }
    }
    pub fn running(&self) -> bool {
        self.0.get() != 0
    }
}
pub async fn sleep(ms: i32) {
    let p = js_sys::Promise::new(&mut |ok, _| {
        let _ = window().set_timeout_with_callback_and_timeout_and_arguments_0(&ok, ms);
    });
    let _ = wasm_bindgen_futures::JsFuture::from(p).await;
}
pub fn raf(f: impl FnOnce(f64) + 'static) -> i32 {
    let c = Closure::once_into_js(f);
    window().request_animation_frame(c.unchecked_ref()).unwrap_or(0)
}

/// Runs the last call once things have been quiet for `ms`.
pub fn debounce(ms: i32, f: impl Fn() + 'static) -> Rc<dyn Fn()> {
    let (t, f) = (Timer::default(), Rc::new(f));
    Rc::new(move || {
        let f = f.clone();
        t.set(ms, move || f())
    })
}
/// Any number of calls within a frame draw once.
#[derive(Clone)]
pub struct RafOnce {
    id: Rc<Cell<i32>>,
    f: Rc<dyn Fn()>,
}
impl RafOnce {
    pub fn new(f: impl Fn() + 'static) -> Self {
        RafOnce { id: Rc::default(), f: Rc::new(f) }
    }
    pub fn call(&self) {
        if self.id.get() != 0 {
            return;
        }
        let (id, f) = (self.id.clone(), self.f.clone());
        self.id.set(raf(move |_| {
            id.set(0);
            f()
        }));
    }
    pub fn cancel(&self) {
        let id = self.id.replace(0);
        if id != 0 {
            let _ = window().cancel_animation_frame(id);
        }
    }
}
/// Runs at most every `ms`; the last call is never lost.
#[derive(Clone)]
pub struct Throttle {
    ms: f64,
    last: Rc<Cell<f64>>,
    t: Timer,
    f: Rc<dyn Fn()>,
}
impl Throttle {
    pub fn new(ms: i32, f: impl Fn() + 'static) -> Self {
        Throttle { ms: ms as f64, last: Rc::default(), t: Timer::default(), f: Rc::new(f) }
    }
    pub fn call(&self) {
        let rem = self.ms - (now_ms() - self.last.get());
        if rem <= 0.0 {
            self.t.clear();
            self.last.set(now_ms());
            (self.f)()
        } else if !self.t.pending() {
            let (last, f) = (self.last.clone(), self.f.clone());
            self.t.set(rem.ceil() as i32, move || {
                last.set(now_ms());
                f()
            });
        }
    }
    pub fn cancel(&self) {
        self.t.clear()
    }
}

thread_local! {
    static KEEP: RefCell<Vec<web_sys::ResizeObserver>> = const { RefCell::new(Vec::new()) };
}
/// Calls `f` when the size of `e` really changed while it is visible.
pub fn on_resize(e: &HtmlElement, f: impl Fn() + 'static) -> web_sys::ResizeObserver {
    let size = Rc::new(Cell::new((e.client_width(), e.client_height())));
    let el = e.clone();
    let run = debounce(120, move || {
        let now = (el.client_width(), el.client_height());
        if !el.is_connected() || now.0 == 0 || now == size.get() {
            return;
        }
        size.set(now);
        f()
    });
    let c = Closure::<dyn FnMut()>::new(move || run()).into_js_value();
    let ro = web_sys::ResizeObserver::new(c.unchecked_ref()).expect("ResizeObserver");
    ro.observe(e);
    ro
}
/// Same, for elements that live as long as the page.
pub fn on_resize_forever(e: &HtmlElement, f: impl Fn() + 'static) {
    let ro = on_resize(e, f);
    KEEP.with_borrow_mut(|k| k.push(ro));
}

// ---------- storage ----------
pub fn ls_get(k: &str) -> Option<String> {
    window().local_storage().ok()??.get_item(k).ok()?
}
pub fn ls_set(k: &str, v: &str) {
    if let Ok(Some(s)) = window().local_storage() {
        let _ = s.set_item(k, v);
    }
}
pub fn encode(s: &str) -> String {
    js_sys::encode_uri_component(s).into()
}
pub fn reduced_motion() -> bool {
    window().match_media("(prefers-reduced-motion: reduce)").ok().flatten().is_some_and(|m| m.matches())
}
