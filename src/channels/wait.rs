//! The wait loop that every channel uses.
//!
//! pnet can block without a limit, and then neither Ctrl-C nor `close` ends the
//! call. The loop therefore waits in short steps without the GIL, and looks
//! around between them.

use std::io;
use std::mem;
use std::os::fd::RawFd;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use libc::{c_int, c_short};
use pyo3::exceptions::{PyTimeoutError, PyValueError};
use pyo3::prelude::*;

use super::errors::{channel_closed, os_error};
use crate::support::errors::packet_error;
use crate::support::guard::contain;

/// The longest time without a look at signals, the deadline and `close`.
pub const MAX_STEP: Duration = Duration::from_millis(100);

/// One direction of a channel: its sender or its receiver.
///
/// Several threads may share it. One of them uses the handle at a time, and
/// only during a step, never while Python code runs. A signal handler can
/// therefore close the channel that its own thread is waiting for.
pub struct Direction<T> {
    state: Mutex<State<T>>,
    changed: Condvar,
}

enum State<T> {
    Idle(T),
    Busy,
    /// Busy, and the thread that uses the handle has to drop it.
    Closing,
    Closed,
}

impl<T: Send> Direction<T> {
    pub fn new(handle: T) -> Self {
        Self {
            state: Mutex::new(State::Idle(handle)),
            changed: Condvar::new(),
        }
    }

    /// Repeats `step` until it returns a value, and returns that value.
    ///
    /// `step` must not block for longer than the duration that it gets, which is
    /// at most [`MAX_STEP`] and may be zero. It returns `None` if nothing
    /// happened in that time. Any error ends the wait, except an interrupted
    /// system call.
    pub fn wait<R: Send>(
        &self,
        py: Python<'_>,
        timeout: Option<f64>,
        mut step: impl FnMut(&mut T, Duration) -> io::Result<Option<R>> + Send,
    ) -> PyResult<R> {
        let deadline = deadline(timeout)?;
        loop {
            let step_end = Instant::now() + MAX_STEP;
            let step_end = deadline.map_or(step_end, |deadline| deadline.min(step_end));

            let outcome = py.detach(|| {
                let Some(mut handle) = self.take(step_end)? else {
                    return Ok(None);
                };
                let result = contain(|| step(&mut handle, time_until(step_end)));
                self.give_back(handle);
                match result {
                    Ok(Ok(value)) => Ok(value),
                    Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => Ok(None),
                    Ok(Err(error)) => Err(Failure::System(error)),
                    Err(_) => Err(Failure::Panicked),
                }
            });

            match outcome {
                Ok(Some(value)) => return Ok(value),
                Ok(None) => {}
                Err(Failure::Closed) => return Err(channel_closed()),
                Err(Failure::System(error)) => return Err(os_error(py, &error)),
                Err(Failure::Panicked) => {
                    return Err(packet_error("pnet cannot handle this packet".to_owned()));
                }
            }
            py.check_signals()?;
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(PyTimeoutError::new_err("timed out"));
            }
        }
    }

    /// Ends every wait and drops the handle before it returns. That takes one
    /// step at most.
    pub fn close(&self, py: Python<'_>) {
        py.detach(|| {
            let mut state = self.lock();
            match *state {
                State::Idle(_) => *state = State::Closed,
                State::Busy => *state = State::Closing,
                State::Closing | State::Closed => {}
            }
            self.changed.notify_all();
            let released = self
                .changed
                .wait_while(state, |state| matches!(state, State::Closing));
            drop(released);
        });
    }

    pub fn is_closed(&self) -> bool {
        matches!(*self.lock(), State::Closing | State::Closed)
    }

    /// Returns `None` if other threads use the handle until `end`.
    fn take(&self, end: Instant) -> Result<Option<T>, Failure> {
        let (mut state, _) = self
            .changed
            .wait_timeout_while(self.lock(), time_until(end), |state| {
                matches!(state, State::Busy)
            })
            .unwrap_or_else(PoisonError::into_inner);
        match mem::replace(&mut *state, State::Busy) {
            State::Idle(handle) => Ok(Some(handle)),
            State::Busy => Ok(None),
            closed @ (State::Closing | State::Closed) => {
                *state = closed;
                Err(Failure::Closed)
            }
        }
    }

    fn give_back(&self, handle: T) {
        let mut state = self.lock();
        *state = if matches!(*state, State::Closing) {
            drop(handle);
            State::Closed
        } else {
            State::Idle(handle)
        };
        self.changed.notify_all();
    }

    /// No thread holds this lock while it waits for the GIL.
    fn lock(&self) -> MutexGuard<'_, State<T>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

enum Failure {
    Closed,
    System(io::Error),
    Panicked,
}

/// `None` waits without limit, and so does a time too far away for the clock.
fn deadline(timeout: Option<f64>) -> PyResult<Option<Instant>> {
    let Some(seconds) = timeout else {
        return Ok(None);
    };
    if seconds.is_nan() || seconds < 0.0 {
        return Err(PyValueError::new_err(format!(
            "timeout must be None or at least 0 seconds, got {seconds}"
        )));
    }
    Ok(Duration::try_from_secs_f64(seconds)
        .ok()
        .and_then(|timeout| Instant::now().checked_add(timeout)))
}

/// Waits until a file is ready for `events`, such as `libc::POLLIN`. Returns
/// `false` if nothing happened within `limit`. An error counts as ready: the next
/// call on the file reports it.
pub fn ready(file: RawFd, events: c_short, limit: Duration) -> io::Result<bool> {
    let mut file = libc::pollfd {
        fd: file,
        events,
        revents: 0,
    };
    // Rounded up, because zero would keep the processor busy until the end.
    let limit = limit.as_nanos().div_ceil(1_000_000) as c_int;
    // SAFETY: `file` is one valid entry.
    match unsafe { libc::poll(&raw mut file, 1, limit) } {
        -1 => Err(io::Error::last_os_error()),
        count => Ok(count > 0),
    }
}

fn time_until(end: Instant) -> Duration {
    end.saturating_duration_since(Instant::now())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channels::errors::ChannelClosedError;
    use crate::channels::testing::{attach, attach_main};
    use crate::support::errors::PacketError;
    use pyo3::exceptions::{PyKeyboardInterrupt, PyOSError};
    use pyo3::types::PyCFunction;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixDatagram;
    use std::sync::Arc;
    use std::thread;

    type Receiver = Direction<UnixDatagram>;

    const SOON: Duration = Duration::from_millis(50);
    const ONE_SECOND: Duration = Duration::from_secs(1);

    /// A receiver on a real socket, and the socket at its other end.
    fn receiver() -> (Arc<Receiver>, UnixDatagram) {
        let (ours, theirs) = UnixDatagram::pair().unwrap();
        (Arc::new(Direction::new(ours)), theirs)
    }

    /// Waits in a real system call, as a channel does.
    fn read(socket: &mut UnixDatagram, limit: Duration) -> io::Result<Option<Vec<u8>>> {
        // The socket would wait forever with a limit of zero.
        socket.set_read_timeout(Some(limit.max(Duration::from_millis(1))))?;
        let mut data = [0; 64];
        match socket.recv(&mut data) {
            Ok(length) => Ok(Some(data[..length].to_vec())),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn receive(py: Python<'_>, from: &Receiver, timeout: Option<f64>) -> PyResult<Vec<u8>> {
        from.wait(py, timeout, read)
    }

    /// Keeps the handle in use for `time`, starting before this returns.
    fn occupy(direction: &Arc<Receiver>, time: Duration) -> thread::JoinHandle<PyResult<()>> {
        let direction = Arc::clone(direction);
        let (started, ready) = std::sync::mpsc::channel();
        let thread = thread::spawn(move || {
            attach(|py| {
                direction.wait(py, None, |_, _| {
                    started.send(()).unwrap();
                    thread::sleep(time);
                    Ok(Some(()))
                })
            })
        });
        ready.recv().unwrap();
        thread
    }

    /// Runs `f` with a Python handler for SIGUSR1, and sends that signal to this
    /// thread `times` times, each after `delay`.
    fn with_signals<R>(
        py: Python<'_>,
        handler: impl Fn(Python<'_>) -> PyResult<()> + Send + Sync + 'static,
        (delay, times): (Duration, usize),
        f: impl FnOnce() -> R,
    ) -> R {
        let signal = py.import("signal").unwrap();
        let number: i32 = signal.getattr("SIGUSR1").unwrap().extract().unwrap();
        let handler =
            PyCFunction::new_closure(py, None, None, move |args, _| handler(args.py())).unwrap();
        let previous = signal.call_method1("signal", (number, handler)).unwrap();

        let this_thread: u64 = py
            .import("threading")
            .and_then(|threading| threading.call_method0("get_ident"))
            .and_then(|ident| ident.extract())
            .unwrap();
        let kill = signal.getattr("pthread_kill").unwrap().unbind();
        let sending = thread::spawn(move || {
            for _ in 0..times {
                thread::sleep(delay);
                Python::attach(|py| kill.call1(py, (this_thread, number)).map(drop)).unwrap();
            }
        });

        let result = f();
        // Without the handler, a late signal would end the test program.
        py.detach(|| sending.join()).unwrap();
        signal.call_method1("signal", (number, previous)).unwrap();
        result
    }

    #[test]
    fn a_file_is_ready_once_data_arrives() {
        let (ours, theirs) = UnixDatagram::pair().unwrap();
        let wait = |limit| {
            let start = Instant::now();
            let ready = ready(ours.as_raw_fd(), libc::POLLIN, limit).unwrap();
            (ready, start.elapsed())
        };
        for limit in [Duration::ZERO, Duration::from_micros(200), SOON] {
            let (ready, elapsed) = wait(limit);
            assert!(!ready && elapsed >= limit, "{limit:?}: {elapsed:?}");
        }
        theirs.send(b"data").unwrap();
        let (ready, elapsed) = wait(ONE_SECOND);
        assert!(ready && elapsed < SOON, "{elapsed:?}");
    }

    #[test]
    fn returns_what_already_arrived_even_without_time_to_wait() {
        let (receiver, sender) = receiver();
        sender.send(b"early").unwrap();
        let data = attach(|py| receive(py, &receiver, Some(0.0))).unwrap();
        assert_eq!(data, b"early");
    }

    #[test]
    fn a_timeout_ends_the_wait_on_time() {
        attach(|py| {
            for (timeout, least_steps) in [(0.0, 1), (0.05, 1), (0.25, 3)] {
                let (receiver, _sender) = receiver();
                let mut limits = Vec::new();
                let start = Instant::now();
                let error = receiver
                    .wait(py, Some(timeout), |socket, limit| {
                        limits.push(limit);
                        read(socket, limit)
                    })
                    .unwrap_err();
                let elapsed = start.elapsed().as_secs_f64();

                assert!(error.is_instance_of::<PyTimeoutError>(py));
                assert!(
                    (timeout..timeout + 0.5).contains(&elapsed),
                    "{timeout}: {elapsed}"
                );
                assert!(limits.len() >= least_steps, "{timeout}: {limits:?}");
                let longest = MAX_STEP.min(Duration::from_secs_f64(timeout));
                assert!(limits.iter().all(|limit| *limit <= longest), "{limits:?}");
            }
        });
    }

    #[test]
    fn no_timeout_and_an_endless_one_wait_for_data() {
        for timeout in [None, Some(f64::INFINITY), Some(1e300)] {
            let (receiver, sender) = receiver();
            thread::spawn(move || {
                thread::sleep(MAX_STEP + SOON);
                sender.send(b"late").unwrap();
            });
            let data = attach(|py| receive(py, &receiver, timeout)).unwrap();
            assert_eq!(data, b"late");
        }
    }

    #[test]
    fn an_impossible_timeout_is_a_value_error() {
        let (receiver, _sender) = receiver();
        attach(|py| {
            for timeout in [-0.001, f64::NEG_INFINITY, f64::NAN] {
                let error = receive(py, &receiver, Some(timeout)).unwrap_err();
                assert!(error.is_instance_of::<PyValueError>(py), "{timeout}");
            }
        });
    }

    #[test]
    fn other_python_threads_run_during_the_wait() {
        let (receiver, sender) = receiver();
        attach(|py| {
            // The data comes only if this thread gets the GIL.
            thread::spawn(move || Python::attach(|_| sender.send(b"from Python").unwrap()));
            assert_eq!(receive(py, &receiver, Some(2.0)).unwrap(), b"from Python");
        });
    }

    #[test]
    fn a_signal_handler_that_raises_ends_the_wait() {
        attach_main(|py| {
            let interrupt = |_: Python<'_>| Err(PyKeyboardInterrupt::new_err(()));
            with_signals(py, interrupt, (SOON, 1), || {
                let (receiver, sender) = receiver();
                let start = Instant::now();
                let error = receive(py, &receiver, Some(5.0)).unwrap_err();
                assert!(error.is_instance_of::<PyKeyboardInterrupt>(py));
                assert!(start.elapsed() < ONE_SECOND);

                sender.send(b"still open").unwrap();
                assert_eq!(receive(py, &receiver, Some(1.0)).unwrap(), b"still open");
            });
        });
    }

    #[test]
    fn other_signals_do_not_change_the_timeout() {
        attach_main(|py| {
            with_signals(
                py,
                |_| Ok(()),
                (Duration::from_millis(30), 5),
                || {
                    let (receiver, _sender) = receiver();
                    let mut interrupted = 0;
                    let start = Instant::now();
                    let error = receiver
                        .wait(py, Some(0.3), |socket, limit| {
                            let result = read(socket, limit);
                            if let Err(error) = &result {
                                assert_eq!(error.kind(), io::ErrorKind::Interrupted);
                                interrupted += 1;
                            }
                            result
                        })
                        .unwrap_err();
                    let elapsed = start.elapsed().as_secs_f64();

                    assert!(error.is_instance_of::<PyTimeoutError>(py));
                    assert!((0.3..0.8).contains(&elapsed), "{elapsed}");
                    assert!(interrupted > 0, "no system call was interrupted");
                },
            );
        });
    }

    #[test]
    fn close_ends_a_wait_in_another_thread_and_releases_the_file() {
        let (receiver, sender) = receiver();
        let waiting = {
            let receiver = Arc::clone(&receiver);
            thread::spawn(move || {
                attach(|py| {
                    let error = receive(py, &receiver, None).unwrap_err();
                    assert!(error.is_instance_of::<ChannelClosedError>(py));
                })
            })
        };
        thread::sleep(SOON);
        assert!(!receiver.is_closed());

        let start = Instant::now();
        attach(|py| receiver.close(py));
        assert!(start.elapsed() < ONE_SECOND);
        assert!(receiver.is_closed());
        assert!(sender.send(b"nobody listens").is_err());
        waiting.join().unwrap();
    }

    #[test]
    fn a_closed_channel_stays_closed() {
        let (receiver, _sender) = receiver();
        attach(|py| {
            receiver.close(py);
            receiver.close(py);
            let error = receive(py, &receiver, None).unwrap_err();
            assert!(error.is_instance_of::<ChannelClosedError>(py));
        });
    }

    #[test]
    fn a_signal_handler_may_close_the_channel_that_its_thread_waits_for() {
        attach_main(|py| {
            let (receiver, sender) = receiver();
            let close = {
                let receiver = Arc::clone(&receiver);
                move |py: Python<'_>| {
                    receiver.close(py);
                    Ok(())
                }
            };
            with_signals(py, close, (SOON, 1), || {
                let start = Instant::now();
                let error = receive(py, &receiver, Some(5.0)).unwrap_err();
                assert!(error.is_instance_of::<ChannelClosedError>(py));
                assert!(start.elapsed() < ONE_SECOND);
            });
            assert!(sender.send(b"nobody listens").is_err());
        });
    }

    #[test]
    fn a_busy_receiver_counts_against_the_timeout() {
        let (receiver, _sender) = receiver();
        let busy = occupy(&receiver, Duration::from_millis(600));
        attach(|py| {
            let start = Instant::now();
            let error = receive(py, &receiver, Some(0.15)).unwrap_err();
            let elapsed = start.elapsed().as_secs_f64();
            assert!(error.is_instance_of::<PyTimeoutError>(py));
            assert!((0.15..0.5).contains(&elapsed), "{elapsed}");
        });
        assert!(busy.join().unwrap().is_ok());
    }

    #[test]
    fn a_signal_handler_ends_the_wait_for_a_busy_receiver() {
        attach_main(|py| {
            let interrupt = |_: Python<'_>| Err(PyKeyboardInterrupt::new_err(()));
            with_signals(py, interrupt, (SOON, 1), || {
                let (receiver, _sender) = receiver();
                let busy = py.detach(|| occupy(&receiver, Duration::from_millis(600)));
                let start = Instant::now();
                let error = receive(py, &receiver, None).unwrap_err();
                assert!(error.is_instance_of::<PyKeyboardInterrupt>(py));
                assert!(start.elapsed() < Duration::from_millis(500));
                assert!(py.detach(|| busy.join()).unwrap().is_ok());
            });
        });
    }

    #[test]
    fn a_waiting_thread_gets_a_receiver_that_becomes_free() {
        let (receiver, sender) = receiver();
        let busy = occupy(&receiver, MAX_STEP + SOON);
        sender.send(b"for the second thread").unwrap();
        let data = attach(|py| receive(py, &receiver, Some(2.0))).unwrap();
        assert_eq!(data, b"for the second thread");
        assert!(busy.join().unwrap().is_ok());
    }

    #[test]
    fn a_failed_step_raises_and_leaves_the_channel_open() {
        let (receiver, sender) = receiver();
        attach(|py| {
            let failed = receiver.wait(py, None, |_, _| -> io::Result<Option<()>> {
                Err(io::Error::from_raw_os_error(1))
            });
            assert!(failed.unwrap_err().is_instance_of::<PyOSError>(py));

            let panicked = receiver.wait(py, None, |_, _| -> io::Result<Option<()>> {
                panic!("a bug in pnet")
            });
            assert!(panicked.unwrap_err().is_instance_of::<PacketError>(py));

            sender.send(b"still open").unwrap();
            assert_eq!(receive(py, &receiver, Some(1.0)).unwrap(), b"still open");
        });
    }
}
