//! The mutex of the program. In a release build it is the one of the standard library.
//!
//! Two threads that take the same two locks in opposite order stop each other for good, and it takes bad luck to see
//! it happen. Debug builds therefore write down which lock was taken while which other one was held, and speak up the
//! first time an order turns out both ways, whether or not anything got stuck. Tests fail on it.
//!
//! One rule comes on top: nothing is locked while the panel database is held. It is the last lock, always.

#[cfg(not(debug_assertions))]
pub use std::sync::{Mutex, MutexGuard};

#[cfg(debug_assertions)]
pub use watched::{Mutex, MutexGuard};

#[cfg(debug_assertions)]
mod watched {
    use std::cell::RefCell;
    use std::collections::{HashMap, HashSet};
    use std::ops::{Deref, DerefMut};
    use std::panic::Location;
    use std::sync::{LazyLock, LockResult, PoisonError, TryLockError};

    /// The type of what is locked, and where it lives: two mutexes of one type are not the same lock.
    type Id = (&'static str, usize);
    type Place = &'static Location<'static>;

    /// lock → the locks taken while it was held, and where
    static ORDER: LazyLock<std::sync::Mutex<HashMap<Id, HashMap<Id, (Place, Place)>>>> = LazyLock::new(Default::default);

    thread_local! {
        static HELD: RefCell<Vec<(Id, Place)>> = const { RefCell::new(Vec::new()) };
    }

    fn leads_to(order: &HashMap<Id, HashMap<Id, (Place, Place)>>, from: Id, to: Id) -> Option<(Place, Place)> {
        let (mut seen, mut todo) = (HashSet::from([from]), vec![(from, None)]);
        while let Some((at, first)) = todo.pop() {
            for (next, places) in order.get(&at).into_iter().flatten() {
                let first = first.or(Some(*places));
                if *next == to {
                    return first;
                }
                if seen.insert(*next) {
                    todo.push((*next, first));
                }
            }
        }
        None
    }

    fn complain(text: String) {
        eprintln!("serverperimeter: LOCK ORDER: {text}");
        if cfg!(test) {
            panic!("{text}");
        }
    }

    fn before(id: Id, at: Place) {
        let held: Vec<(Id, Place)> = HELD.with_borrow(Clone::clone);
        for (h, taken) in held {
            if h == id {
                complain(format!("{} taken at {at} while the same thread holds it since {taken}", id.0));
                continue;
            }
            let other = {
                let mut order = ORDER.lock().unwrap_or_else(PoisonError::into_inner);
                if order.get(&h).is_some_and(|m| m.contains_key(&id)) {
                    continue;
                }
                let other = leads_to(&order, id, h);
                order.entry(h).or_default().insert(id, (taken, at));
                other
            };
            if let Some((a, b)) = other {
                complain(format!("{} (held since {taken}) then {} at {at}; elsewhere the other way round: {a}, then {b}", h.0, id.0));
            } else if h.0.ends_with("::Connection") && h.0.starts_with("panel ") {
                complain(format!("{} taken at {at} while the panel database is held since {taken}", id.0));
            }
        }
    }

    pub struct Mutex<T> {
        name: &'static str,
        inner: std::sync::Mutex<T>,
    }

    impl<T> Mutex<T> {
        pub const fn new(v: T) -> Mutex<T> {
            Mutex { name: "", inner: std::sync::Mutex::new(v) }
        }

        fn id(&self) -> Id {
            (if self.name.is_empty() { std::any::type_name::<T>() } else { self.name }, std::ptr::from_ref(&self.inner) as usize)
        }

        #[track_caller]
        pub fn lock(&self) -> LockResult<MutexGuard<'_, T>> {
            let (id, at) = (self.id(), Location::caller());
            before(id, at);
            let r = self.inner.lock();
            HELD.with_borrow_mut(|h| h.push((id, at)));
            match r {
                Ok(g) => Ok(MutexGuard { id, inner: g }),
                Err(e) => Err(PoisonError::new(MutexGuard { id, inner: e.into_inner() })),
            }
        }

        /// Never waits, so it cannot be part of a standstill; what is taken under it still counts.
        #[track_caller]
        pub fn try_lock(&self) -> Result<MutexGuard<'_, T>, TryLockError<MutexGuard<'_, T>>> {
            let (id, at) = (self.id(), Location::caller());
            let took = |inner| {
                HELD.with_borrow_mut(|h| h.push((id, at)));
                MutexGuard { id, inner }
            };
            match self.inner.try_lock() {
                Ok(g) => Ok(took(g)),
                Err(TryLockError::WouldBlock) => Err(TryLockError::WouldBlock),
                Err(TryLockError::Poisoned(e)) => Err(TryLockError::Poisoned(PoisonError::new(took(e.into_inner())))),
            }
        }
    }

    impl Mutex<rusqlite::Connection> {
        /// The panel database: the last lock.
        pub const fn last(v: rusqlite::Connection) -> Self {
            Mutex { name: "panel rusqlite::Connection", inner: std::sync::Mutex::new(v) }
        }
    }

    impl<T: Default> Default for Mutex<T> {
        fn default() -> Self {
            Mutex::new(T::default())
        }
    }

    pub struct MutexGuard<'a, T> {
        id: Id,
        inner: std::sync::MutexGuard<'a, T>,
    }

    impl<T> Deref for MutexGuard<'_, T> {
        type Target = T;
        fn deref(&self) -> &T {
            &self.inner
        }
    }

    impl<T> DerefMut for MutexGuard<'_, T> {
        fn deref_mut(&mut self) -> &mut T {
            &mut self.inner
        }
    }

    impl<T> Drop for MutexGuard<'_, T> {
        fn drop(&mut self) {
            HELD.with_borrow_mut(|h| {
                if let Some(i) = h.iter().rposition(|x| x.0 == self.id) {
                    h.remove(i);
                }
            });
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn an_order_that_turns_out_both_ways_is_reported() {
            struct A;
            struct B;
            let (a, b) = (Mutex::new(A), Mutex::new(B));
            {
                let _x = a.lock().unwrap();
                let _y = b.lock().unwrap();
            }
            {
                let _x = a.lock().unwrap();
                let _y = b.lock().unwrap();
            }
            let _y = b.lock().unwrap();
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(a.lock())));
            assert!(r.is_err(), "the other way round, though nothing is stuck");
        }

        #[test]
        fn nothing_is_locked_under_the_panel_database() {
            let (db, other) = (Mutex::last(rusqlite::Connection::open_in_memory().unwrap()), Mutex::new(1u8));
            {
                let _o = other.lock().unwrap();
                let _d = db.lock().unwrap();
            }
            let (db, other) = (Mutex::last(rusqlite::Connection::open_in_memory().unwrap()), Mutex::new(1u16));
            let _d = db.lock().unwrap();
            assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(other.lock()))).is_err());
        }
    }
}
