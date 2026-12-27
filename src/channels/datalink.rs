use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::OsStrExt;

use pnet::packet::ethernet::{EtherType, EtherTypes};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as system;
#[cfg(not(target_os = "linux"))]
mod macos;
#[cfg(not(target_os = "linux"))]
use macos as system;

use super::errors::{ChannelClosedError, os_error};
use super::interface::NetworkInterface;
use super::wait::Direction;
use crate::packets::build::{Input, PayloadInput};
use crate::support::errors::packet_error;

/// Size of an Ethernet header, and of the two hardware addresses at its start.
const HEADER: usize = 14;
const ADDRESSES: usize = 12;

const BUFFER_SIZES: std::ops::RangeInclusive<usize> = 64..=524_288;

/// Sends and receives whole frames on one network interface.
///
/// Close it with `close` or a `with` block. Threads may share a channel, and one
/// can send while another one receives. Iterating yields each frame and ends
/// when the channel is closed.
#[pyclass(frozen, module = "pnet.datalink")]
pub struct DatalinkChannel {
    interface: NetworkInterface,
    sender: Direction<system::Sender>,
    receiver: Direction<system::Receiver>,
}

#[pymethods]
impl DatalinkChannel {
    /// The interface that the channel uses.
    #[getter]
    fn interface(&self) -> NetworkInterface {
        self.interface.clone()
    }

    /// Whether the channel is closed.
    #[getter]
    fn closed(&self) -> bool {
        self.receiver.is_closed()
    }

    /// Send one frame, as bytes or as a packet. It starts with its Ethernet
    /// header.
    ///
    /// Raises `TimeoutError` if the interface does not take the frame within
    /// `timeout` seconds. Without a timeout it waits.
    #[pyo3(signature = (frame, /, timeout=None))]
    fn send(&self, py: Python<'_>, frame: PayloadInput, timeout: Option<f64>) -> PyResult<()> {
        let frame = frame.check().map_err(packet_error)?.unwrap_or_default();
        if frame.len() < HEADER {
            return Err(packet_error(format!(
                "a frame has a header of {HEADER} bytes, got {} bytes",
                frame.len()
            )));
        }
        self.sender
            .wait(py, timeout, |sender, limit| sender.send(&frame, limit))
    }

    /// Wait for the next frame and return its bytes.
    ///
    /// Raises `TimeoutError` if none arrives within `timeout` seconds. Without a
    /// timeout it waits until a frame arrives.
    #[pyo3(signature = (timeout=None))]
    fn receive<'py>(&self, py: Python<'py>, timeout: Option<f64>) -> PyResult<Bound<'py, PyBytes>> {
        let frame = self
            .receiver
            .wait(py, timeout, |receiver, limit| receiver.receive(limit))?;
        Ok(PyBytes::new(py, &frame))
    }

    /// Close the channel. A thread that waits for it gets a
    /// `ChannelClosedError`.
    fn close(&self, py: Python<'_>) {
        self.sender.close(py);
        self.receiver.close(py);
    }

    fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    #[pyo3(signature = (*_exception: "object"))]
    fn __exit__(&self, py: Python<'_>, _exception: &Bound<'_, pyo3::types::PyTuple>) {
        self.close(py);
    }

    fn __iter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    fn __next__<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyBytes>>> {
        match self.receive(py, None) {
            Err(error) if error.is_instance_of::<ChannelClosedError>(py) => Ok(None),
            frame => frame.map(Some),
        }
    }

    fn __repr__(&self) -> String {
        let state = if self.closed() { "closed" } else { "open" };
        format!("<DatalinkChannel {:?} {state}>", self.interface.name())
    }
}

#[derive(FromPyObject)]
pub enum InterfaceInput {
    #[pyo3(transparent)]
    Listed(Py<NetworkInterface>),
    #[pyo3(transparent)]
    Name(OsString),
}

impl InterfaceInput {
    fn find(self) -> io::Result<NetworkInterface> {
        match self {
            Self::Listed(interface) => Ok(interface.get().clone()),
            Self::Name(name) => super::interface::list()?
                .into_iter()
                .find(|interface| interface.name().as_bytes() == name.as_bytes())
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ENODEV)),
        }
    }
}

/// Open a channel on a network interface, which `interfaces` lists. Its name is
/// enough. This needs root, or the capability `CAP_NET_RAW` on Linux.
///
/// `read_buffer_size` is the size of the longest frame that `receive` returns
/// whole. The rest of a longer frame is cut off.
#[pyfunction]
#[pyo3(signature = (interface, /, *, read_buffer_size=131_072))]
pub fn open_datalink_channel(
    py: Python<'_>,
    interface: InterfaceInput,
    read_buffer_size: usize,
) -> PyResult<DatalinkChannel> {
    if !BUFFER_SIZES.contains(&read_buffer_size) {
        return Err(PyValueError::new_err(format!(
            "read_buffer_size must be from {} to {}, got {read_buffer_size}",
            BUFFER_SIZES.start(),
            BUFFER_SIZES.end()
        )));
    }
    py.detach(|| {
        let interface = interface.find()?;
        let (sender, receiver) = system::open(interface.pnet(), read_buffer_size)?;
        Ok(DatalinkChannel {
            interface,
            sender: Direction::new(sender),
            receiver: Direction::new(receiver),
        })
    })
    .map_err(|error| os_error(py, &error))
}

/// Puts an Ethernet header in front of an IP packet that has no link header. The
/// addresses in it are empty.
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn with_header(packet: &[u8]) -> Vec<u8> {
    let EtherType(ethertype) = match packet.first().map(|byte| byte >> 4) {
        Some(4) => EtherTypes::Ipv4,
        Some(6) => EtherTypes::Ipv6,
        _ => EtherType(0),
    };
    [&[0; ADDRESSES], &ethertype.to_be_bytes()[..], packet].concat()
}

/// Nothing arrived in time, or another thread or channel was faster.
fn is_not_ready(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_packet_without_a_link_header_gets_one_that_matches() {
        for (first, ethertype) in [(0x45, [0x08, 0x00]), (0x60, [0x86, 0xDD]), (0x10, [0, 0])] {
            let expected = [&[0; 12][..], &ethertype, &[first, 1, 2]].concat();
            assert_eq!(with_header(&[first, 1, 2]), expected);
        }
        assert_eq!(with_header(&[]), [0; HEADER]);
    }
}
