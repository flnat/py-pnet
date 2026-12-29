//! Options that only Linux has.

use std::os::fd::RawFd;

use pnet::datalink::{FanoutOption, FanoutType};
use pyo3::IntoPyObjectExt;
use pyo3::exceptions::{PyNotImplementedError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyDict;

use crate::packets::build::{Input, UInt};

/// Shares the frames of an interface between channels, so that each frame
/// arrives at one of them. Only on Linux.
///
/// Channels with the same `group_id`, from 0 to 65535, form a group. `type` is a
/// `FanoutType`, and tells how Linux chooses the channel.
///
/// `defrag` joins the fragments of an IP packet first, so that all of them arrive
/// at the same channel. `rollover` passes a frame on to the next channel if the
/// chosen one is full.
///
/// `open_channel` raises `OSError` with `EINVAL` if a channel does not fit into its
/// group. All channels of a group need the same interface, the same `ethertype`
/// and the same values here. The group can also belong to another program. The
/// type `ROLLOVER` cannot have `rollover=True`.
#[pyclass(frozen, eq, hash, module = "pnet.datalink")]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fanout(FanoutOption);

#[pymethods]
impl Fanout {
    #[new]
    #[pyo3(signature = (group_id, r#type, *, defrag=false, rollover=false))]
    fn new(
        group_id: UInt<u16, 16>,
        r#type: UInt<u8, 8>,
        defrag: bool,
        rollover: bool,
    ) -> PyResult<Self> {
        let group_id = group_id
            .check()
            .map_err(|problem| wrong("group_id", &problem))?;
        let fanout_type = match r#type.check() {
            Ok(Some(0)) => FanoutType::HASH,
            Ok(Some(1)) => FanoutType::LB,
            Ok(Some(2)) => FanoutType::CPU,
            Ok(Some(3)) => FanoutType::ROLLOVER,
            Ok(Some(4)) => FanoutType::RND,
            Ok(Some(5)) => FanoutType::QM,
            _ => return Err(wrong("type", "must be a FanoutType with a name")),
        };
        Ok(Self(FanoutOption {
            group_id: group_id.unwrap_or_default(),
            fanout_type,
            defrag,
            rollover,
        }))
    }

    /// Number of the group.
    #[getter]
    fn group_id(&self) -> u16 {
        self.0.group_id
    }

    /// How Linux chooses the channel, as in `FanoutType`.
    #[getter]
    fn r#type(&self) -> u8 {
        self.0.fanout_type as u8
    }

    /// Whether Linux joins the fragments of an IP packet first.
    #[getter]
    fn defrag(&self) -> bool {
        self.0.defrag
    }

    /// Whether a frame goes to the next channel if the chosen one is full.
    #[getter]
    fn rollover(&self) -> bool {
        self.0.rollover
    }

    fn __copy__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    fn __deepcopy__(slf: Py<Self>, _memo: &Bound<'_, PyAny>) -> Py<Self> {
        slf
    }

    fn __reduce__<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyAny>> {
        let py = slf.py();
        let fanout = slf.get();
        let options = PyDict::new(py);
        options.set_item("defrag", fanout.defrag())?;
        options.set_item("rollover", fanout.rollover())?;
        // Calls the class with arguments and keyword arguments.
        let new = py.import("copyreg")?.getattr("__newobj_ex__")?;
        let arguments = (fanout.group_id(), fanout.r#type());
        (new, (slf.get_type(), arguments, options)).into_bound_py_any(py)
    }

    fn __repr__(&self) -> String {
        let python = |value| if value { "True" } else { "False" };
        format!(
            "Fanout(group_id={}, type={}, defrag={}, rollover={})",
            self.0.group_id,
            self.r#type(),
            python(self.0.defrag),
            python(self.0.rollover)
        )
    }
}

/// What the caller passed. `None` stands for an argument that was left out.
#[cfg_attr(not(target_os = "linux"), expect(dead_code))]
pub struct LinuxOptions {
    pub promiscuous: Option<bool>,
    pub ethertype: Option<u16>,
    pub fanout: Option<FanoutOption>,
    pub socket_fd: Option<RawFd>,
}

impl LinuxOptions {
    pub fn new(
        promiscuous: Option<bool>,
        ethertype: Option<UInt<u16, 16>>,
        fanout: Option<Py<Fanout>>,
        socket_fd: Option<RawFd>,
    ) -> PyResult<Self> {
        let passed = [
            ("promiscuous", promiscuous.is_some()),
            ("ethertype", ethertype.is_some()),
            ("fanout", fanout.is_some()),
            ("socket_fd", socket_fd.is_some()),
        ];
        let elsewhere = !cfg!(target_os = "linux");
        if let Some((name, _)) = passed.iter().find(|(_, passed)| elsewhere && *passed) {
            let problem = format!("{name} works only on Linux");
            return Err(PyNotImplementedError::new_err(problem));
        }
        Ok(Self {
            promiscuous,
            ethertype: ethertype.map(valid_ethertype).transpose()?,
            fanout: fanout.map(|fanout| fanout.get().0),
            socket_fd,
        })
    }
}

/// Smaller numbers are sizes or have a special meaning for Linux, such as "all".
fn valid_ethertype(ethertype: UInt<u16, 16>) -> PyResult<u16> {
    match ethertype.check() {
        Ok(Some(ethertype @ 0x600..)) => Ok(ethertype),
        _ => Err(wrong("ethertype", "must be between 0x600 and 0xffff")),
    }
}

fn wrong(name: &str, problem: &str) -> PyErr {
    PyValueError::new_err(format!("{name} {problem}"))
}
