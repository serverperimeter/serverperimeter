//! The open edition: what stands in for the paid modules, which are compiled in instead with the feature `pro`
//! (`pro/rs/mod.rs`, not part of this repository). Every name here has a counterpart there; the two are kept alike.

use crate::config::Config;
use crate::db::Db;
use crate::paid::{Refusal, NEEDS_ONE};
use crate::App;
use axum::routing::get;
use axum::Router;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

/// The map files the paid modules keep. HAProxy still reads them.
const MAPS: [&str; 7] = ["abuse", "feed", "trap", "google_ua", "google_ok", "rdns_allow", "rdns_deny"];

pub struct Modules;

impl Modules {
    pub fn open(_: &Config) -> Result<Modules, String> {
        Ok(Modules)
    }

    /// The paid paths answer as they do in the full edition without a licence.
    pub fn refusal(&self, _: &Db, path: &str) -> Option<Refusal> {
        let module = crate::paid::module_of(path)?;
        Some(Refusal { module, licence: "none", err: NEEDS_ONE })
    }

    pub fn abuse_listed(&self, _: &str) -> bool {
        false
    }

    pub fn answered(&self, _: &App, _: &str, _: Option<i64>, _: Option<&str>) -> bool {
        false
    }

    pub fn abuse_sync(&self) -> Value {
        json!({"n": 0, "ms": 0.0, "at": 0.0})
    }

    pub fn touch(&self) {}

    pub fn changed(&self, _: &App, _: &str) {}

    pub fn resync(&self, _: &App, _: &str) -> bool {
        true
    }
}

pub fn hook(_: &Arc<App>, _: &'static str, _: Value) {}

/// Nothing here can check these two, so only an empty one is taken; what is stored stays as it is.
pub fn restorable(key: &str, v: &Value) -> bool {
    !crate::setup::truthy(&v[if key == "feeds_traps" { "paths" } else { "rules" }])
}

/// The full edition may have run here before: what it left in its maps would stay in force with nobody to look after it.
pub fn start(app: &Arc<App>) {
    let app = app.clone();
    tokio::spawn(async move {
        loop {
            let a = app.clone();
            let emptied = tokio::task::spawn_blocking(move || MAPS.into_iter().filter(|m| !a.writer.maps.sync(m, &[])).count() == 0).await;
            if emptied.unwrap_or(true) {
                return;
            }
            // HAProxy was not there to be told
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
}

pub fn visitor_routes() -> Router<Arc<App>> {
    Router::new()
}

pub fn routes() -> Router<Arc<App>> {
    let licence = || async { crate::auth::json(axum::http::StatusCode::OK, &json!({"state": "none", "modules": crate::paid::modules(|_| false)})) };
    Router::new().route("/api/licence", get(licence).post(crate::rest))
}

pub fn serve_with(_: &Router) {}

pub fn licence_command(_: &Config, _: &[String]) -> i32 {
    eprintln!("serverperimeter: the open edition needs no licence");
    2
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[tokio::test]
    async fn paid_paths_ask_for_a_licence() {
        let db = Db::open(":memory:").unwrap();
        let below = |p: &str| if p.ends_with('/') { format!("{p}x") } else { p.to_string() };
        let paid = crate::paid::PAID.iter().flat_map(|m| m.1.iter().map(|p| (m.0, below(p))));
        for (module, path) in paid {
            let r = Modules.refusal(&db, &path).unwrap_or_else(|| panic!("{path} is open")).answer();
            assert_eq!(r.status(), StatusCode::PAYMENT_REQUIRED, "{path}");
            let body = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
            assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), json!({"ok": false, "err": NEEDS_ONE, "licence": "none", "module": module}), "{path}");
        }
        for path in ["/api/anomalies", "/api/licence", "/api/graph2x", "/api/ip/192.0.2.1/profile", "/api/bans"] {
            assert!(Modules.refusal(&db, path).is_none(), "{path}");
        }
    }

    #[test]
    fn settings_nobody_can_check_are_not_restored() {
        assert!(restorable("feeds_traps", &json!({"auto": {"enabled": true}})) && restorable("autodefense", &json!({"rules": []})));
        assert!(!restorable("feeds_traps", &json!({"paths": [{"pattern": "/x"}]})) && !restorable("autodefense", &json!({"rules": [{}]})));
    }
}
