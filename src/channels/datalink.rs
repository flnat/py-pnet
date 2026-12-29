use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;

use pnet::packet::ethernet::{EtherType, EtherTypes};
use pyo3::exceptions::{PyOSError, PyValueError};
use pyo3::inspect::PyStaticExpr;
use pyo3::prelude::*;
use pyo3::type_hint_union;
use pyo3::types::PyBytes;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as system;
#[cfg(not(target_os = "linux"))]
mod macos;
#[cfg(not(target_os = "linux"))]
use macos as system;
mod options;

pub use options::Fanout;
use options::LinuxOptions;

use super::errors::{ChannelClosedError, open_error, os_error};
use super::interface::NetworkInterface;
use super::wait::Direction;
use crate::packets::build::{Input, PayloadInput, UInt};
use crate::support::errors::{explain, packet_error, wrong_type};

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

pub enum InterfaceInput {
    Listed(Py<NetworkInterface>),
    Name(OsString),
}

impl<'py> FromPyObject<'_, 'py> for InterfaceInput {
    type Error = PyErr;

    const INPUT_TYPE: PyStaticExpr = type_hint_union!(
        &<Py<NetworkInterface> as FromPyObject<'_, '_>>::INPUT_TYPE,
        &<OsString as FromPyObject<'_, '_>>::INPUT_TYPE
    );

    fn extract(object: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        if let Ok(interface) = object.extract() {
            return Ok(Self::Listed(interface));
        }
        object.extract().map(Self::Name).map_err(|error| {
            explain(object.py(), error, || {
                wrong_type("a network interface or its name", object)
            })
        })
    }
}

impl InterfaceInput {
    fn find(self, py: Python<'_>) -> PyResult<NetworkInterface> {
        match self {
            Self::Listed(interface) => Ok(interface.get().clone()),
            Self::Name(name) => py
                .detach(super::interface::list)
                .map_err(|error| os_error(py, &error))?
                .into_iter()
                .find(|interface| interface.name().as_bytes() == name.as_bytes())
                .ok_or_else(|| no_interface(&name)),
        }
    }
}

/// The text of the system for this number is about devices, and on macOS about
/// operations that they don't support.
fn no_interface(name: &OsStr) -> PyErr {
    let message = format!("there is no network interface {name:?}. interfaces() lists them");
    PyOSError::new_err((libc::ENODEV, message))
}

/// Open a channel on a network interface, which `interfaces` lists. Its name is
/// enough. This needs root, or the capability `CAP_NET_RAW` on Linux.
///
/// `read_buffer_size` is the size of the longest frame that `receive` returns
/// whole. The rest of a longer frame is cut off.
///
/// The other options work only on Linux, and raise `NotImplementedError`
/// elsewhere:
///
/// `promiscuous` asks the interface for frames to other computers too. It is on
/// unless you pass `False`.
///
/// `ethertype`, such as `EtherType.IPV4`, receives only packets of one protocol
/// that arrive from outside, without their Ethernet header. The channel cannot
/// send. Linux has already removed the VLAN tag of a packet, so nothing shows it.
///
/// `fanout` shares the frames with other channels.
///
/// `socket_fd` is the number of an `AF_PACKET` socket to use, which another
/// process may have opened as root. It must have the type `SOCK_RAW`, or
/// `SOCK_DGRAM` together with `ethertype`. Open it with protocol 0, because it
/// otherwise collects frames of all interfaces before. The channel binds the
/// socket and makes it non-blocking, but does not close it. Close the socket too
/// when you are done. Until then it stays bound, in promiscuous mode and in its
/// group.
#[pyfunction]
#[pyo3(signature = (interface, /, *, read_buffer_size=131_072, promiscuous=None, ethertype=None, fanout=None, socket_fd=None))]
pub fn open_datalink_channel(
    py: Python<'_>,
    interface: InterfaceInput,
    read_buffer_size: usize,
    promiscuous: Option<bool>,
    ethertype: Option<UInt<u16, 16>>,
    fanout: Option<Py<Fanout>>,
    socket_fd: Option<RawFd>,
) -> PyResult<DatalinkChannel> {
    if !BUFFER_SIZES.contains(&read_buffer_size) {
        return Err(PyValueError::new_err(format!(
            "read_buffer_size must be from {} to {}, got {read_buffer_size}",
            BUFFER_SIZES.start(),
            BUFFER_SIZES.end()
        )));
    }
    let options = LinuxOptions::new(promiscuous, ethertype, fanout, socket_fd)?;
    let interface = interface.find(py)?;
    let (sender, receiver) = py
        .detach(|| system::open(interface.pnet(), read_buffer_size, options))
        .map_err(|error| open_error(py, &error))?;
    Ok(DatalinkChannel {
        interface,
        sender: Direction::new(sender),
        receiver: Direction::new(receiver),
    })
}

/// Puts an Ethernet header in front of an IP packet that has no link header. The
/// addresses in it are empty.
fn with_header(packet: &[u8]) -> Vec<u8> {
    let EtherType(ethertype) = match packet.first().map(|byte| byte >> 4) {
        Some(4) => EtherTypes::Ipv4,
        Some(6) => EtherTypes::Ipv6,
        _ => EtherType(0),
    };
    [&[0; ADDRESSES], &ethertype.to_be_bytes()[..], packet].concat()
}

/// The IP packet in a frame that goes to an interface without link headers.
fn without_header(frame: &[u8]) -> io::Result<&[u8]> {
    let (header, packet) = frame.split_at(HEADER);
    let sent = [EtherTypes::Ipv4, EtherTypes::Ipv6];
    if sent
        .map(|kind| kind.0.to_be_bytes())
        .contains(&[header[12], header[13]])
    {
        return Ok(packet);
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "an interface without a link header sends only IP packets",
    ))
}

fn unknown_link(link_type: impl std::fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("py-pnet does not support interfaces of link type {link_type}"),
    )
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

    #[test]
    fn only_ip_packets_lose_their_header() {
        for packet in [&[0x45, 1, 2][..], &[0x60, 1, 2]] {
            assert_eq!(without_header(&with_header(packet)).unwrap(), packet);
        }
        for frame in [&with_header(&[])[..], &[8; HEADER], &[6; 60]] {
            let error = without_header(frame).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        }
    }
}
