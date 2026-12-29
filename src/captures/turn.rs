use std::collections::VecDeque;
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
    /// Each thread is in here at most once. If it waits and a signal handler calls the
    /// writer again, the handler takes its place, and not one behind it.
    waiting: VecDeque<Thread>,
}

/// The turn is over when this is dropped.
pub struct Guard<'a>(&'a Turn);

/// The place in the queue is free when this is dropped, also after an error.
struct Place<'a>(&'a Turn, ThreadId);

impl Turn {
    /// Waits without the GIL, which the other thread may need, and looks for signals.
    /// A thread that already has its turn would wait for itself: a signal handler or
    /// the file called the writer again.
    pub fn take(&self, py: Python<'_>) -> PyResult<Guard<'_>> {
        let this = thread::current();
        let mut _place = None;
        loop {
            {
                let mut state = self.lock();
                if state.owner == Some(this.id()) {
                    return Err(PyRuntimeError::new_err(
                        "the writer is called again while it writes",
                    ));
                }
                let first = state.waiting.front();
                if state.owner.is_none() && first.is_none_or(|first| first.id() == this.id()) {
                    state.owner = Some(this.id());
                    return Ok(Guard(self));
                }
                if state.waiting.iter().all(|other| other.id() != this.id()) {
                    state.waiting.push_back(this.clone());
                    _place = Some(Place(self, this.id()));
                }
            }
            // `wake_next` also ends a wait that begins only after it.
            py.detach(|| thread::park_timeout(MAX_STEP));
            py.check_signals()?;
        }
    }

    /// No thread holds this lock while it waits for the GIL.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl State {
    fn wake_next(&self) {
        if self.owner.is_none() {
            self.waiting.front().map(Thread::unpark);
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

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.waiting.retain(|thread| thread.id() != self.1);
        state.wake_next();
    }
}
