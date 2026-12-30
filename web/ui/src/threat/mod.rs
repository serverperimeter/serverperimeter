//! Geography and the blocked list; what they share with the threat screens of the paid modules.
use crate::prelude::*;

mod blocked;
mod blocked_charts;
pub(crate) mod cells;
mod geo;
mod geo_view;

pub(crate) use blocked::Blocked;
pub use cells::{asn_cell, bars_html, colgroup, ip_cell, pairs, score_html};
pub(crate) use geo::Geo;

/// Lookups inside the root element of one screen; whatever is missing is left out silently.
macro_rules! scope {
    () => {
        thread_local! { static EL: RefCell<Option<HtmlElement>> = const { RefCell::new(None) }; }
        #[allow(dead_code)]
        fn set_el(e: &HtmlElement) {
            EL.with_borrow_mut(|x| *x = Some(e.clone()))
        }
        #[allow(dead_code)]
        fn root_el() -> Option<HtmlElement> {
            EL.with_borrow(|x| x.clone())
        }
        #[allow(dead_code)]
        fn q(sel: &str) -> Option<HtmlElement> {
            root_el()?.q(sel)
        }
        #[allow(dead_code)]
        fn put(sel: &str, html: &str) {
            if let Some(e) = q(sel) {
                e.html(html)
            }
        }
        #[allow(dead_code)]
        fn text(sel: &str, s: &str) {
            if let Some(e) = q(sel) {
                e.txt(s)
            }
        }
        #[allow(dead_code)]
        fn shown() -> bool {
            root_el().is_some_and(|e| !e.hidden())
        }
    };
}
pub(crate) use scope;

// ---------- small helpers of the screens ----------
/// `t(key, {n, v: fmt(n)})`
pub(crate) fn count(key: &str, v: impl Into<Num>) -> String {
    let n = v.into().0;
    tf(key, &[("n", &n.unwrap_or(0.0)), ("v", &fmt(n))])
}
/// GET with the global window: `path?m=…`
pub(crate) async fn tq(path: &str) -> Res {
    api(&format!("{path}{}m={}", if path.contains('?') { '&' } else { '?' }, state().m)).await
}
pub(crate) fn empty(html: &str) -> String {
    format!("<div class=\"empty\">{html}</div>")
}
pub(crate) fn job(f: impl Future<Output = Res<()>> + 'static) -> Job {
    Box::pin(f)
}
/// Promise.allSettled: all run at once.
pub(crate) async fn settle(jobs: Vec<Job>) -> Vec<Res<()>> {
    let waiting: Vec<_> = jobs
        .into_iter()
        .map(|j| {
            let (tx, rx) = futures_channel::oneshot::channel();
            spawn(async move {
                let _ = tx.send(j.await);
            });
            rx
        })
        .collect();
    let mut out = Vec::with_capacity(waiting.len());
    for rx in waiting {
        out.push(rx.await.unwrap_or(Ok(())));
    }
    out
}
/// The rule dialog, nothing to do afterwards.
pub(crate) fn ask(r: Rule) {
    spawn(async move {
        action_dialog(r).await;
    })
}
