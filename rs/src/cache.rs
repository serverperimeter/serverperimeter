//! Answers that take long to work out, kept for a short while and worked out once for all who ask meanwhile.

use crate::lock::Mutex;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub type Slot<T> = Arc<Mutex<Option<(Instant, T)>>>;

/// One computation a key at a time; the result is good for `ttl`.
pub fn cached<K: std::hash::Hash + Eq, T: Clone>(slots: &Mutex<HashMap<K, Slot<T>>>, key: K, ttl: Duration, make: impl FnOnce() -> T) -> T {
    let mut all = slots.lock().unwrap_or_else(|e| e.into_inner());
    if all.len() > 200 {
        // the keys name what visitors of the panel asked for, so there is no end to them; one being made is kept
        all.retain(|_, s| s.try_lock().map_or(true, |g| g.as_ref().is_none_or(|(at, _)| at.elapsed() < Duration::from_secs(600))));
    }
    let slot = all.entry(key).or_default().clone();
    drop(all);
    let mut g = slot.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, v)) = g.as_ref() {
        if at.elapsed() < ttl {
            return v.clone();
        }
    }
    let v = make();
    *g = Some((Instant::now(), v.clone()));
    v
}

/// Lets go of answers nobody has asked for in a while (one being computed stays).
pub fn drop_stale<K: std::hash::Hash + Eq, T>(slots: &Mutex<HashMap<K, Slot<T>>>, after: Duration) {
    slots.lock().unwrap_or_else(|e| e.into_inner()).retain(|_, s| match s.try_lock() {
        Ok(g) => g.as_ref().is_some_and(|(at, _)| at.elapsed() < after),
        Err(_) => true,
    });
}

/// Answers by name and number of minutes (or days).
#[derive(Default)]
pub struct Answers(Mutex<HashMap<(String, i64), Slot<Arc<Value>>>>);

impl Answers {
    pub fn shared(&self, name: &str, m: i64, ttl: u64, make: impl FnOnce() -> Value) -> Arc<Value> {
        cached(&self.0, (name.to_string(), m), Duration::from_secs(ttl), || Arc::new(make()))
    }

    /// Computed once for all who ask within `ttl` seconds.
    pub fn keep(&self, name: &str, m: i64, ttl: u64, make: impl FnOnce() -> Value) -> Value {
        (*self.shared(name, m, ttl, make)).clone()
    }

    pub fn forget_old(&self) {
        drop_stale(&self.0, Duration::from_secs(600));
    }
}
