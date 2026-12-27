//! Keeps panics from pnet inside the library.
//!
//! pnet panics on some malformed packets. `contain` turns such a panic into a
//! value, and the hook keeps its message off stderr.

use std::cell::Cell;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Once;

thread_local! {
    static CONTAINED: Cell<bool> = const { Cell::new(false) };
}

/// The closure passed to [`contain`] panicked.
#[derive(Debug, PartialEq, Eq)]
pub struct Panicked;

/// Silences the panic hook on threads that are inside [`contain`].
pub fn install_hook() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let previous = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            if !CONTAINED.get() {
                previous(info);
            }
        }));
    });
}

/// Runs `f` and reports a panic as `Err(Panicked)`.
pub fn contain<T>(f: impl FnOnce() -> T) -> Result<T, Panicked> {
    let outer = CONTAINED.replace(true);
    let result = panic::catch_unwind(AssertUnwindSafe(f));
    CONTAINED.set(outer);
    result.map_err(|_| Panicked)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static REPORTED: AtomicUsize = AtomicUsize::new(0);

    #[test]
    fn contains_panics_silently_and_leaves_others_alone() {
        panic::set_hook(Box::new(|_| {
            REPORTED.fetch_add(1, Ordering::SeqCst);
        }));
        install_hook();

        assert_eq!(contain(|| 7), Ok(7));
        assert_eq!(contain(|| -> u8 { panic!("inside") }), Err(Panicked));
        let nested = contain(|| {
            let inner = contain(|| -> u8 { panic!("inner") });
            assert_eq!(inner, Err(Panicked));
            panic!("outer")
        });
        assert_eq!(nested, Err::<(), _>(Panicked));
        assert_eq!(REPORTED.load(Ordering::SeqCst), 0);

        assert!(panic::catch_unwind(|| panic!("outside")).is_err());
        assert_eq!(REPORTED.load(Ordering::SeqCst), 1);
    }
}
