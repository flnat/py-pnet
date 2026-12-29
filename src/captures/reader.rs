use std::sync::{Mutex, MutexGuard, TryLockError};

use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyTuple;
use pyo3::{PyTraverseError, PyVisit};

use super::file::FileInput;
use super::format::Format;
use super::packet::CapturedPacket;
use super::source::{Failure, Source};

/// Reads the packets of a `.pcap` or `.pcapng` file, one after another.
///
/// `file` is a path or an open binary file, such as a pipe or the result of
/// `gzip.open`. The reader reads the start of the file at once.
///
/// Iterating yields each packet once. If the file ends inside a packet, it raises
/// `EOFError` after the last whole one, and `PacketError` if the file is damaged.
///
/// Close it with `close` or a `with` block. That closes the file only if you passed
/// a path. Only one thread at a time can read.
#[pyclass(frozen, module = "pnet.pcap")]
pub struct PcapReader {
    state: Mutex<State>,
}

struct State {
    /// None after closing.
    source: Option<Source>,
    format: Format,
    /// How many packets the reader has returned.
    count: u64,
    /// Whether the last packet was read, or the first one that cannot be read.
    over: bool,
}

#[pymethods]
impl PcapReader {
    #[new]
    #[pyo3(signature = (file, /))]
    fn new(py: Python<'_>, file: FileInput<false>) -> PyResult<Self> {
        let mut source = Source::open(py, file)?;
        let format = match Format::read(py, &mut source) {
            Ok(format) => format,
            Err(failure) => {
                source.close(py)?;
                return Err(failure.into());
            }
        };
        Ok(Self {
            state: Mutex::new(State {
                source: Some(source),
                format,
                count: 0,
                over: false,
            }),
        })
    }

    /// Whether the reader is closed.
    #[getter]
    fn closed(&self) -> bool {
        // A reader in use is open.
        self.lock().is_ok_and(|state| state.source.is_none())
    }

    /// Close the reader, and the file if you passed its path.
    fn close(&self, py: Python<'_>) -> PyResult<()> {
        let source = self.lock()?.source.take();
        source.map_or(Ok(()), |source| source.close(py))
    }

    fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    #[pyo3(signature = (*_exception: "object"))]
    fn __exit__(&self, py: Python<'_>, _exception: &Bound<'_, PyTuple>) -> PyResult<()> {
        self.close(py)
    }

    fn __iter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    fn __next__<'py>(&self, py: Python<'py>) -> PyResult<Option<CapturedPacket<'py>>> {
        let state = &mut *self.lock()?;
        let Some(source) = &mut state.source else {
            return Err(PyValueError::new_err("the reader is closed"));
        };
        if state.over {
            return Ok(None);
        }
        match state.format.next(py, source, state.count + 1) {
            Ok(Some(packet)) => {
                state.count += 1;
                Ok(Some(packet))
            }
            Ok(None) => {
                state.over = true;
                Ok(None)
            }
            Err(Failure::Contents(error)) => {
                state.over = true;
                Err(error)
            }
            Err(Failure::File(error)) => Err(error),
        }
    }

    // There is no `__clear__`: the file is older than the reader, so a cycle always
    // has another object that Python can clear.
    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        // A reader in use is not garbage.
        match self.state.try_lock() {
            Ok(state) => state.source.iter().try_for_each(|it| it.traverse(&visit)),
            Err(_) => Ok(()),
        }
    }
}

impl PcapReader {
    /// Never waits. The thread that has the lock may need Python to go on, and the
    /// file itself could use the reader.
    fn lock(&self) -> PyResult<MutexGuard<'_, State>> {
        match self.state.try_lock() {
            Ok(state) => Ok(state),
            Err(TryLockError::Poisoned(error)) => Ok(error.into_inner()),
            Err(TryLockError::WouldBlock) => Err(PyRuntimeError::new_err(
                "the reader is in use, for example by another thread",
            )),
        }
    }
}
