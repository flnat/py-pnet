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
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    /// Runs `f` and returns its result with the number of panics that the hook
    /// reported on this thread. The hook belongs to the whole test program, so
    /// other threads still report to the previous one, which is back at the end
    /// even if `f` panics.
    fn count_reports<T>(f: impl FnOnce() -> T) -> (thread::Result<T>, usize) {
        let count = Arc::new(AtomicUsize::new(0));
        let previous = Arc::new(panic::take_hook());
        let this_thread = thread::current().id();
        panic::set_hook(Box::new({
            let (count, previous) = (Arc::clone(&count), Arc::clone(&previous));
            move |info| {
                if thread::current().id() == this_thread {
                    count.fetch_add(1, Ordering::SeqCst);
                } else {
                    previous(info);
                }
            }
        }));
        let result = panic::catch_unwind(AssertUnwindSafe(f));
        panic::set_hook(Box::new(move |info| previous(info)));
        (result, count.load(Ordering::SeqCst))
    }

    #[test]
    fn contains_panics_silently_and_leaves_others_alone() {
        // The results are checked outside, where a failure has a message again.
        let (results, reports) = count_reports(|| {
            install_hook();
            let fine = contain(|| 7);
            let inside = contain(|| -> u8 { panic!("inside") });
            let mut inner = Ok(());
            let outer = contain(|| {
                inner = contain(|| panic!("inner"));
                panic!("outer")
            });
            let outside = panic::catch_unwind(|| panic!("outside"));
            (fine, inside, inner, outer, outside.is_err())
        });
        let (fine, inside, inner, outer, outside) = results.unwrap();
        assert_eq!((fine, inside), (Ok(7), Err(Panicked)));
        assert_eq!((inner, outer), (Err(Panicked), Err::<(), _>(Panicked)));
        assert!(outside);
        assert_eq!(reports, 1, "only the panic outside is reported");
    }
}
