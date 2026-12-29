use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::{self, Thread, ThreadId};

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;

use crate::channels::wait::MAX_STEP;

/// Lets one thread at a time use a file. The one that has waited longest is next.
///
/// Without this order, a thread that writes without a pause would keep all others
/// out: it has the GIL each time the turn is free.
#[derive(Default)]
pub struct Turn(Mutex<State>);

#[derive(Default)]
struct State {
    owner: Option<ThreadId>,
    /// The number of the latest call.
    latest: u64,
    /// The threads that wait, by the numbers of their calls. The lowest one is next.
    waiting: BTreeMap<u64, Thread>,
}

/// The turn is over when this is dropped.
pub struct Guard<'a>(&'a Turn);

impl Turn {
    /// Waits without the GIL, which the other thread may need, and looks for signals.
    pub fn take(&self, py: Python<'_>) -> PyResult<Guard<'_>> {
        let this = thread::current();
        let number = self.lock().next_number();
        while !self.try_take(number, &this)? {
            // `wake_next` also ends a wait that begins only after it.
            py.detach(|| thread::park_timeout(MAX_STEP));
            // A signal handler can wait for other threads, or call the writer itself. So
            // this thread leaves the queue for it, but keeps its number.
            self.lock().leave(number);
            py.check_signals()?;
        }
        Ok(Guard(self))
    }

    /// Joins the queue if others are first.
    fn try_take(&self, number: u64, this: &Thread) -> PyResult<bool> {
        let mut state = self.lock();
        // The thread would wait for itself: a signal handler or the file called the
        // writer again.
        if state.owner == Some(this.id()) {
            return Err(PyRuntimeError::new_err(
                "the writer is called again while it writes",
            ));
        }
        let first = state.waiting.keys().next();
        let free = state.owner.is_none() && first.is_none_or(|first| number < *first);
        if free {
            state.owner = Some(this.id());
        } else {
            state.waiting.insert(number, this.clone());
        }
        Ok(free)
    }

    /// No thread holds this lock while it waits for the GIL.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl State {
    fn next_number(&mut self) -> u64 {
        self.latest += 1;
        self.latest
    }

    fn leave(&mut self, number: u64) {
        self.waiting.remove(&number);
        self.wake_next();
    }

    fn wake_next(&self) {
        if self.owner.is_none() {
            self.waiting.values().next().map(Thread::unpark);
        }
    }
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.owner = None;
        state.wake_next();
    }
}
