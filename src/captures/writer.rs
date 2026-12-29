use std::ops::RangeInclusive;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{SystemTime, UNIX_EPOCH};

use pyo3::exceptions::{PyBlockingIOError, PyOSError, PyOverflowError, PyTypeError, PyValueError};
use pyo3::inspect::PyStaticExpr;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyTuple};
use pyo3::{PyTraverseError, PyVisit, intern};

use super::file::{FileInput, not_an_end, text_mode};
use super::packet::{self, Info};
use super::pcap;
use super::turn::Turn;
use crate::packets::build::{Input, PayloadInput};

const ETHERNET: u16 = 1;

/// Writes packets to a `.pcap` file, which tcpdump and Wireshark can open.
///
/// `file` is a path or an open binary file, such as a pipe. A file at the path is
/// overwritten. An open file has to be at its start.
///
/// `link_type` says what the packets start with. Without it, the first
/// `CapturedPacket` decides, and anything else means Ethernet. The header of the file
/// is then written with the first packet, `flush` or `close`, otherwise at once.
///
/// Close it with `close` or a `with` block. That closes the file only if you passed
/// a path. Threads may share a writer. After an error of the file, only `close`
/// works, because the file can end inside a packet.
#[pyclass(frozen, module = "pnet.pcap")]
pub struct PcapWriter {
    file: Py<PyAny>,
    /// The method that writes.
    write: Py<PyAny>,
    /// Whether py-pnet opened the file.
    ours: bool,
    /// Set together with the header of the file.
    link_type: OnceLock<u16>,
    /// Every call that uses the file or changes something needs its turn.
    turn: Turn,
    broken: AtomicBool,
    closed: AtomicBool,
}

#[pymethods]
impl PcapWriter {
    #[new]
    #[pyo3(signature = (file, /, *, link_type=None))]
    fn new(py: Python<'_>, file: FileInput<true>, link_type: Option<Whole>) -> PyResult<Self> {
        // Opening empties an existing file, so everything else is checked before.
        let link_type = link_type
            .map(|number| number.check("link_type", 0..=u16::MAX.into()))
            .transpose()?;
        let (file, ours) = match file {
            FileInput::Path(path) => {
                check_name(path.bind(py))?;
                (py.import("io")?.call_method1("open", (path, "wb"))?, true)
            }
            FileInput::Open(file) => {
                let file = file.into_bound(py);
                check_position(&file)?;
                (file, false)
            }
        };
        let writer = Self {
            write: file.getattr("write")?.unbind(),
            file: file.unbind(),
            ours,
            link_type: OnceLock::new(),
            turn: Turn::default(),
            broken: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        };
        // Shows at once whether the file takes bytes.
        let started = writer.check_mode(py).and_then(|()| match link_type {
            Some(link_type) => writer.start(py, link_type as u16),
            None => Ok(()),
        });
        if let Err(error) = started {
            if ours {
                // The first error says more than one from closing.
                let _ = writer.file.call_method0(py, "close");
            }
            return Err(error);
        }
        Ok(writer)
    }

    /// What the packets start with. `None` until `link_type`, the first packet,
    /// `flush` or `close` decides it.
    #[getter]
    fn link_type(&self) -> Option<u16> {
        self.link_type.get().copied()
    }

    /// Whether the writer is closed.
    #[getter]
    fn closed(&self) -> bool {
        self.closed.load(Relaxed)
    }

    /// Add one packet, as bytes or as a packet.
    ///
    /// `time_ns` is its time in nanoseconds since 1970 in UTC. Without it, a
    /// `CapturedPacket` keeps its own, and anything else gets the current time.
    ///
    /// `original_length` is the size of the packet on the network, if the bytes are
    /// only its start. A `CapturedPacket` keeps its own.
    ///
    /// Raises `ValueError` if the file cannot hold a value or the packet, and if a
    /// `CapturedPacket` has another link type than the file.
    #[pyo3(signature = (packet, /, *, time_ns=None, original_length=None))]
    fn write(
        &self,
        py: Python<'_>,
        packet: PacketInput,
        time_ns: Option<Whole>,
        original_length: Option<Whole>,
    ) -> PyResult<()> {
        let PacketInput { data, info } = packet;
        let time_ns = match (time_ns, &info) {
            (Some(time_ns), _) => time_ns,
            (None, None) => Whole::now(),
            (None, Some(info)) => match info.time_ns(py)? {
                Some(time_ns) => time_ns,
                None => {
                    return Err(PyValueError::new_err(
                        "the captured packet has no time. Pass time_ns",
                    ));
                }
            },
        };
        let time_ns = time_ns.check("time_ns", 0..=pcap::LAST_TIME)?;
        let size = data.len() as u64;
        let original_length = match (original_length, &info) {
            (Some(length), _) => length.check("original_length", size..=u32::MAX.into())?,
            // A file can state a size below that of the packet. The copy keeps it.
            (None, Some(info)) => info.original_length.into(),
            (None, None) => size,
        };

        let _turn = self.turn.take(py)?;
        self.check_open()?;
        let decided = self.link_type();
        let link_type = match (decided, &info) {
            (Some(file), Some(info)) if file != info.link_type => {
                return Err(PyValueError::new_err(format!(
                    "the packet has the link type {}, but the file has {file}",
                    info.link_type
                )));
            }
            (Some(link_type), _) => link_type,
            (None, Some(info)) => info.link_type,
            (None, None) => ETHERNET,
        };
        let limit = pcap::largest_packet(link_type);
        if size > limit.into() {
            return Err(PyValueError::new_err(format!(
                "a packet of the link type {link_type} can have {limit} bytes, got {size}"
            )));
        }
        let header = pcap::packet_header(time_ns, data.len() as u32, original_length as u32);
        if decided.is_some() {
            return self.put(join(py, &[&header, &data])?);
        }
        let start = pcap::file_header(link_type);
        self.put_start(link_type, join(py, &[&start, &header, &data])?)
    }

    /// Pass everything on to the system, so that other programs can read it.
    fn flush(&self, py: Python<'_>) -> PyResult<()> {
        let _turn = self.turn.take(py)?;
        self.check_open()?;
        self.finish_header(py)?;
        let Some(flush) = self.file.bind(py).getattr_opt("flush")? else {
            return Ok(());
        };
        self.watch(py, flush.call0().map(drop))
    }

    /// Close the writer, and the file if you passed its path.
    fn close(&self, py: Python<'_>) -> PyResult<()> {
        let _turn = self.turn.take(py)?;
        if self.closed.swap(true, Relaxed) {
            return Ok(());
        }
        let finished = self.finish_header(py);
        let closed = if self.ours {
            let closed = self.file.call_method0(py, "close");
            closed.map(drop).map_err(|error| not_an_end(py, error))
        } else {
            Ok(())
        };
        finished.and(closed)
    }

    fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    #[pyo3(signature = (*_exception: "object"))]
    fn __exit__(&self, py: Python<'_>, _exception: &Bound<'_, PyTuple>) -> PyResult<()> {
        self.close(py)
    }

    // There is no `__clear__`, for the same reason as in the reader.
    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        visit.call(&self.file)?;
        visit.call(&self.write)
    }
}

impl PcapWriter {
    fn check_open(&self) -> PyResult<()> {
        if self.closed.load(Relaxed) {
            return Err(PyValueError::new_err("the writer is closed"));
        }
        if self.broken.load(Relaxed) {
            return Err(PyValueError::new_err(
                "the file raised an error before, so it can end inside a packet",
            ));
        }
        Ok(())
    }

    fn check_mode(&self, py: Python<'_>) -> PyResult<()> {
        let nothing = PyBytes::new(py, &[]);
        match self.write.bind(py).call1((nothing,)) {
            Err(error) if error.is_instance_of::<PyTypeError>(py) => {
                Err(text_mode(py, "wb", Some(error)))
            }
            result => result.map(drop).map_err(|error| not_an_end(py, error)),
        }
    }

    fn start(&self, py: Python<'_>, link_type: u16) -> PyResult<()> {
        self.put_start(link_type, PyBytes::new(py, &pcap::file_header(link_type)))
    }

    /// Writes the start of the file. Only the thread that has its turn calls this,
    /// and only once.
    fn put_start(&self, link_type: u16, data: Bound<'_, PyBytes>) -> PyResult<()> {
        self.link_type.get_or_init(|| link_type);
        self.put(data)
    }

    /// Does nothing after an error of the file, because `put_start` sets the link type
    /// before it writes.
    fn finish_header(&self, py: Python<'_>) -> PyResult<()> {
        match self.link_type() {
            Some(_) => Ok(()),
            None => self.start(py, ETHERNET),
        }
    }

    fn put(&self, mut data: Bound<'_, PyBytes>) -> PyResult<()> {
        let py = data.py();
        // A raw file can take less than everything.
        while let Some(taken) = self.watch(py, self.put_some(&data))? {
            // A signal can be the reason. Its handler has to run before the next call
            // waits, maybe forever.
            self.watch(py, py.check_signals())?;
            data = PyBytes::new(py, &data.as_bytes()[taken..]);
        }
        Ok(())
    }

    /// Returns how many bytes the file took, or None if it took them all.
    fn put_some(&self, data: &Bound<'_, PyBytes>) -> PyResult<Option<usize>> {
        let py = data.py();
        let answer = self.write.bind(py).call1((data,))?;
        if answer.is_none() {
            // Other objects than Python's raw files often return nothing.
            let raw = py.import("io")?.getattr("RawIOBase")?;
            if self.file.bind(py).is_instance(&raw)? {
                let message = "the file cannot take more data now";
                return Err(PyBlockingIOError::new_err((libc::EAGAIN, message)));
            }
            return Ok(None);
        }
        if answer.is_instance_of::<PyBool>() {
            // Python would take it for the number 0 or 1.
            return Ok(None);
        }
        match answer.extract::<usize>() {
            Ok(0) => Err(PyOSError::new_err("the file takes no more data")),
            Ok(taken) if taken < data.as_bytes().len() => Ok(Some(taken)),
            _ => Ok(None),
        }
    }

    /// Remembers an error of the file.
    fn watch<T>(&self, py: Python<'_>, result: PyResult<T>) -> PyResult<T> {
        result.map_err(|error| {
            self.broken.store(true, Relaxed);
            not_an_end(py, error)
        })
    }
}

fn join<'py>(py: Python<'py>, parts: &[&[u8]]) -> PyResult<Bound<'py, PyBytes>> {
    let size = parts.iter().map(|part| part.len()).sum();
    // Unlike `PyBytes::new`, this reports missing memory as an error.
    PyBytes::new_with(py, size, |mut rest| {
        for part in parts {
            let (start, end) = rest.split_at_mut(part.len());
            start.copy_from_slice(part);
            rest = end;
        }
        Ok(())
    })
}

/// The name says that the file should have a format that py-pnet does not write.
fn check_name(path: &Bound<'_, PyAny>) -> PyResult<()> {
    let name = path.py().import("os")?.call_method1("fsdecode", (path,))?;
    let name: String = name.str()?.to_string_lossy().into_owned();
    if name.to_ascii_lowercase().ends_with(".pcapng") {
        return Err(PyValueError::new_err(
            "py-pnet cannot write .pcapng files. Use a name that ends in .pcap",
        ));
    }
    Ok(())
}

/// A header in the middle of a file would make it unreadable. A pipe has no position.
fn check_position(file: &Bound<'_, PyAny>) -> PyResult<()> {
    let py = file.py();
    let Some(tell) = file.getattr_opt(intern!(py, "tell"))? else {
        return Ok(());
    };
    match tell.call0() {
        Ok(position) if position.eq(0)? => Ok(()),
        Ok(position) => Err(PyValueError::new_err(format!(
            "a capture has to begin at the start of the file, but the file is at {position}"
        ))),
        Err(error) if error.is_instance_of::<PyOSError>(py) => Ok(()),
        Err(error) => Err(not_an_end(py, error)),
    }
}

/// A packet to write, with what is known if it is a `CapturedPacket`.
struct PacketInput {
    data: Vec<u8>,
    info: Option<Info>,
}

impl<'py> FromPyObject<'_, 'py> for PacketInput {
    type Error = PyErr;

    const INPUT_TYPE: PyStaticExpr = PayloadInput::INPUT_TYPE;

    fn extract(object: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        let data = PayloadInput::extract(object)?.check();
        Ok(Self {
            data: data.map_err(PyValueError::new_err)?.unwrap_or_default(),
            info: packet::info(&object)?,
        })
    }
}

/// A whole number that is checked later, when its limits are known.
pub enum Whole {
    Fits(u64),
    /// Its text, because it is negative or larger than 64 bits.
    Outside(String),
}

impl<'py> FromPyObject<'_, 'py> for Whole {
    type Error = PyErr;

    const INPUT_TYPE: PyStaticExpr = <u64 as FromPyObject<'_, '_>>::INPUT_TYPE;

    fn extract(object: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        match object.extract::<u64>() {
            Ok(number) => Ok(Self::Fits(number)),
            Err(error) if error.is_instance_of::<PyOverflowError>(object.py()) => {
                Ok(Self::Outside(object.str()?.to_string_lossy().into_owned()))
            }
            Err(error) => Err(error),
        }
    }
}

impl Whole {
    fn now() -> Self {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(time) => u64::try_from(time.as_nanos())
                .map_or_else(|_| Self::Outside(time.as_nanos().to_string()), Self::Fits),
            Err(error) => Self::Outside(format!("-{}", error.duration().as_nanos())),
        }
    }

    fn check(self, name: &str, limits: RangeInclusive<u64>) -> PyResult<u64> {
        let number = match self {
            Self::Fits(number) if limits.contains(&number) => return Ok(number),
            Self::Fits(number) => number.to_string(),
            Self::Outside(number) => number,
        };
        Err(PyValueError::new_err(format!(
            "{name} must be from {} to {}, got {number}",
            limits.start(),
            limits.end()
        )))
    }
}
