//! An embedded Python for the Rust tests, which finds the `pnet` package.

use std::sync::mpsc::{Sender, channel};
use std::sync::{LazyLock, Mutex};
use std::thread;

use pyo3::prelude::*;

type Task = Box<dyn FnOnce() + Send>;

/// Python runs signal handlers only on the thread that started it.
static MAIN_THREAD: LazyLock<Mutex<Sender<Task>>> = LazyLock::new(|| {
    let (tasks, queue) = channel::<Task>();
    let (started, ready) = channel();
    thread::spawn(move || {
        Python::initialize();
        Python::attach(|py| {
            let path = py.import("sys").unwrap().getattr("path").unwrap();
            let source = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
            path.call_method1("append", (source,)).unwrap();
        });
        started.send(()).unwrap();
        for task in queue {
            task();
        }
    });
    ready.recv().unwrap();
    Mutex::new(tasks)
});

/// Runs `f` with Python on the thread of the test.
pub fn attach<R>(f: impl FnOnce(Python<'_>) -> R) -> R {
    LazyLock::force(&MAIN_THREAD);
    Python::attach(f)
}

/// Runs `f` on Python's main thread, one test after another.
pub fn attach_main<R: Send + 'static>(f: impl FnOnce(Python<'_>) -> R + Send + 'static) -> R {
    let (done, result) = channel();
    let task = Box::new(move || drop(done.send(Python::attach(f))));
    MAIN_THREAD.lock().unwrap().send(task).unwrap();
    result.recv().expect("the task on Python's main thread")
}
