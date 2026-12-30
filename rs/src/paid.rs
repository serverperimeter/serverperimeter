//! What a licence opens: the modules and the paths they answer. The modules themselves are not part of the open
//! edition; `crate::pro` is either them or the stand-in for them (`open.rs`).

use crate::App;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{Response, StatusCode};
use axum::middleware::Next;
use serde_json::{json, Value};
use std::sync::Arc;

/// module key (the interface has its name), the paths it answers
pub const PAID: &[(&str, &[&str])] = &[
    ("threat", &["/api/threat/", "/api/graph2", "/api/ipclass"]),
    ("abuse", &["/api/abuse"]),
    ("feeds", &["/api/feeds"]),
    ("google", &["/api/google", "/api/gb/"]),
    ("rdns", &["/api/rdns"]),
    ("dc", &["/api/dc"]),
    ("ipauto", &["/api/cases", "/api/ipauto/"]),
    ("digest", &["/api/digest"]),
    ("mcp", &["/api/mcp/", "/mcp"]),
    ("memory", &["/api/mem/", "/api/memory"]),
    ("mysql", &["/api/my/"]),
];

/// The paid module answering `path`, if it is one.
pub fn module_of(path: &str) -> Option<&'static str> {
    PAID.iter().find(|m| m.1.iter().any(|p| if p.ends_with('/') { path.starts_with(p) } else { path == *p || path.strip_prefix(p).is_some_and(|r| r.starts_with('/')) })).map(|m| m.0)
}

/// The modules as `/api/licence` lists them.
pub fn modules(on: impl Fn(&str) -> bool) -> Value {
    PAID.iter().map(|m| json!({"key": m.0, "on": on(m.0), "paths": m.1})).collect()
}

/// Why a module does not answer.
pub struct Refusal {
    pub module: &'static str,
    /// the state of the licence
    pub licence: &'static str,
    pub err: &'static str,
}

/// Without any licence.
pub const NEEDS_ONE: &str = "Bu özellik lisans gerektirir.";

impl Refusal {
    pub fn answer(&self) -> Response<Body> {
        crate::by_rust(crate::auth::json(StatusCode::PAYMENT_REQUIRED, &json!({"ok": false, "err": self.err, "licence": self.licence, "module": self.module})))
    }
}

/// Paid modules answer only with a licence that covers them; everything else passes.
pub async fn gate(State(app): State<Arc<App>>, req: Request, next: Next) -> Response<Body> {
    match app.pro.refusal(&app.db, req.uri().path()) {
        Some(r) => r.answer(),
        None => next.run(req).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_of_paid_modules() {
        assert_eq!(module_of("/api/threat/ips"), Some("threat"));
        assert_eq!(module_of("/api/graph2"), Some("threat"));
        assert_eq!(module_of("/api/graph2/cluster-action"), Some("threat"));
        assert_eq!(module_of("/api/abuse"), Some("abuse"));
        assert_eq!(module_of("/api/abuse/report"), Some("abuse"));
        assert_eq!(module_of("/mcp"), Some("mcp"));
        assert_eq!(module_of("/api/my/queries"), Some("mysql"));
        for free in ["/api/graph", "/api/ban", "/api/mode", "/api/stats", "/api/dcx", "/api/googlebot", "/api/licence", "/", "/static/dist/bundle.wasm", "/api/server"] {
            assert_eq!(module_of(free), None, "{free}");
        }
    }
}
