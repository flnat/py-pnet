use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, ThreadId};

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;

use crate::channels::wait::MAX_STEP;

/// Lets one thread at a time use a file. The others wait for their turn.
#[derive(Default)]
pub struct Turn {
    owner: Mutex<Option<ThreadId>>,
    over: Condvar,
}

/// The turn is over when this is dropped.
pub struct Guard<'a>(&'a Turn);

impl Turn {
    /// Waits without the GIL, which the other thread may need, and looks for signals.
    /// A thread that already has its turn would wait for itself: a signal handler or
    /// the file called the writer again.
    pub fn take(&self, py: Python<'_>) -> PyResult<Guard<'_>> {
        let this = thread::current().id();
        loop {
            {
                let mut owner = self.lock();
                match *owner {
                    None => {
                        *owner = Some(this);
                        return Ok(Guard(self));
                    }
                    Some(owner) if owner == this => {
                        return Err(PyRuntimeError::new_err(
                            "the writer is called again while it writes",
                        ));
                    }
                    Some(_) => {}
                }
            }
            py.detach(|| {
                let waited = self
                    .over
                    .wait_timeout_while(self.lock(), MAX_STEP, |owner| owner.is_some());
                drop(waited);
            });
            py.check_signals()?;
        }
    }

    /// No thread holds this lock while it waits for the GIL.
    fn lock(&self) -> MutexGuard<'_, Option<ThreadId>> {
        self.owner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        *self.0.lock() = None;
        self.0.over.notify_one();
    }
}
