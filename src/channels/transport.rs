//! Raw IP channels: packets of one protocol, without an Ethernet frame.

use std::io;
use std::mem;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use pnet::packet::Packet;
use pnet::packet::ip::{IpNextHeaderProtocol, IpNextHeaderProtocols};
use pnet::packet::ipv4::Ipv4Packet;
use pnet::transport::TransportChannelType::{Layer3, Layer4};
use pnet::transport::TransportProtocol::{Ipv4, Ipv6};
use pnet::transport::{TransportReceiver, TransportSender, transport_channel};
use pnet_sys::FileDesc;
use pyo3::exceptions::PyValueError;
use pyo3::inspect::PyStaticExpr;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyTuple};

use super::errors::{ChannelClosedError, open_error};
use super::wait::{Direction, ready};
use crate::packets::build::{AddressInput, Input, PayloadInput, UInt};
use crate::support::errors::packet_error;

/// No IP packet is larger.
const BUFFER_SIZE: usize = 65_536;

/// What macOS keeps of the packets that nobody has received yet. By default it
/// is 8192 bytes, and macOS drops a larger packet without an error.
const MACOS_QUEUE_SIZE: libc::c_int = 262_144;

/// Sends and receives the packets of one IP protocol. Open it with
/// `open_channel`, and use it in a `with` statement to close it at the end.
///
/// Iterating over it yields what `receive` returns, until it is closed.
/// Several threads can share a channel.
#[pyclass(frozen, module = "pnet.transport")]
pub struct TransportChannel {
    sender: Direction<TransportSender>,
    receiver: Direction<TransportReceiver>,
    version: u8,
    whole_packets: bool,
    file: libc::c_int,
}

/// Opens a channel for an IP protocol, such as `IPProtocol.ICMP`.
///
/// `version` is the IP version, 4 or 6. ICMP needs 4 and ICMPv6 needs 6, and the
/// other one raises `ValueError`. This usually needs root, and raises
/// `PermissionError` without it. `ttl` and `ecn` are the values that `set_ttl`
/// and `set_ecn` change later. Without them, the system chooses.
///
/// With `whole_packets`, the channel sends and receives IPv4 packets with their
/// header. You can parse and build them with `IPv4`. The header has its own TTL
/// and ECN value, so `ttl` and `ecn` raise `ValueError`. The system computes the
/// checksum of the header again, so you can't send a wrong one. Without the
/// "don't fragment" flag, it also replaces an identification of 0.
///
/// macOS never delivers TCP or UDP packets to a channel, and by default it
/// sends no packet with more than 8192 bytes.
#[pyfunction(name = "open_transport_channel")]
#[pyo3(signature = (protocol, *, version: "SupportsIndex" = 4, whole_packets = false, ttl = None, ecn = None))]
pub fn open_channel(
    py: Python<'_>,
    protocol: UInt<u8, 8>,
    #[pyo3(from_py_with = ip_version)] version: u8,
    whole_packets: bool,
    ttl: Option<UInt<u8, 8>>,
    ecn: Option<UInt<u8, 2>>,
) -> PyResult<TransportChannel> {
    let ttl = ttl.map(valid_ttl).transpose()?;
    let ecn = ecn.map(|ecn| valid("ecn", ecn)).transpose()?;
    let protocol = IpNextHeaderProtocol(valid("protocol", protocol)?);
    check_icmp(protocol, version)?;
    let kind = match (version, whole_packets) {
        (4, false) => Layer4(Ipv4(protocol)),
        (4, true) => Layer3(protocol),
        (_, false) => Layer4(Ipv6(protocol)),
        (_, true) => {
            let message = "whole_packets needs IP version 4: pnet has no such channel for IPv6";
            return Err(PyValueError::new_err(message));
        }
    };
    if whole_packets {
        for (name, given) in [("ttl", ttl.is_some()), ("ecn", ecn.is_some())] {
            if given {
                return Err(in_the_packet(name));
            }
        }
    }
    let (sender, receiver) = transport_channel(BUFFER_SIZE, kind)
        .and_then(|(sender, receiver)| {
            prepare(&receiver.socket)?;
            if let Some(ttl) = ttl {
                set_ttl(&sender.socket, version, ttl)?;
            }
            if let Some(ecn) = ecn {
                set_ecn(&sender.socket, version, ecn)?;
            }
            Ok((sender, receiver))
        })
        .map_err(|error| open_error(py, &error))?;
    Ok(TransportChannel {
        file: sender.socket.fd,
        sender: Direction::new(sender),
        receiver: Direction::new(receiver),
        version,
        whole_packets,
    })
}

#[pymethods]
impl TransportChannel {
    /// Sends one packet, given as bytes or as a packet object, to an IP address.
    ///
    /// The system adds the IP header, unless the channel has `whole_packets`.
    /// Then the packet keeps the destination in its header. Linux takes the route
    /// to `destination`, and macOS ignores it and takes the route to the address
    /// in the header.
    ///
    /// Raises `TimeoutError` if the system doesn't take the packet within
    /// `timeout` seconds.
    #[pyo3(signature = (data, destination, timeout = None))]
    fn send(
        &self,
        py: Python<'_>,
        data: PayloadInput,
        destination: Destination,
        timeout: Option<f64>,
    ) -> PyResult<()> {
        let destination = destination.check(self.version)?;
        let data = valid("data", data)?;
        let least = Ipv4Packet::minimum_packet_size();
        if self.whole_packets && data.len() < least {
            let length = data.len();
            return Err(packet_error(format!(
                "a whole IPv4 packet needs at least {least} bytes, got {length}"
            )));
        }
        self.sender.wait(py, timeout, |sender, limit| {
            write(sender, limit, &data, destination)
        })
    }

    /// Waits for a packet. Returns its bytes and the address that it came from.
    /// The bytes start after the IP header, unless the channel has
    /// `whole_packets`.
    ///
    /// Raises `TimeoutError` if none arrives within `timeout` seconds.
    #[pyo3(signature = (timeout = None))]
    fn receive<'py>(
        &self,
        py: Python<'py>,
        timeout: Option<f64>,
    ) -> PyResult<(Bound<'py, PyBytes>, IpAddr)> {
        receive(py, &self.receiver, timeout)
    }

    /// Sets the TTL, or the hop limit of IPv6, for the packets that are sent from
    /// now on, from 1 to 255. It also applies to multicast. With `whole_packets`,
    /// this raises `ValueError`, because the TTL is in the header.
    #[pyo3(signature = (ttl, /))]
    fn set_ttl(&self, py: Python<'_>, ttl: UInt<u8, 8>) -> PyResult<()> {
        let ttl = valid_ttl(ttl)?;
        if self.whole_packets {
            return Err(in_the_packet("ttl"));
        }
        self.sender.wait(py, None, |sender, _| {
            set_ttl(&sender.socket, self.version, ttl).map(Some)
        })
    }

    /// Sets the congestion notification for the packets that are sent from now on.
    /// With `whole_packets`, this raises `ValueError`, because it is in the header.
    #[pyo3(signature = (ecn, /))]
    fn set_ecn(&self, py: Python<'_>, ecn: UInt<u8, 2>) -> PyResult<()> {
        let ecn = valid("ecn", ecn)?;
        if self.whole_packets {
            return Err(in_the_packet("ecn"));
        }
        self.sender.wait(py, None, |sender, _| {
            set_ecn(&sender.socket, self.version, ecn).map(Some)
        })
    }

    /// The number of the socket, to wait for several channels with `selectors`.
    /// It never blocks. The channel still owns and closes it. A closed channel
    /// returns -1, as a closed socket does.
    fn fileno(&self) -> libc::c_int {
        // An error would keep `selectors` from forgetting a closed channel.
        if self.closed() { -1 } else { self.file }
    }

    /// Closes the channel. Threads that wait for it get a `ChannelClosedError`,
    /// and loops over it end. Closing it again does nothing.
    fn close(&self, py: Python<'_>) {
        self.sender.close(py);
        self.receiver.close(py);
    }

    /// Whether the channel is closed.
    #[getter]
    fn closed(&self) -> bool {
        self.sender.is_closed()
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    #[pyo3(signature = (*_args: "object"))]
    fn __exit__(&self, py: Python<'_>, _args: &Bound<'_, PyTuple>) {
        self.close(py);
    }

    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__<'py>(&self, py: Python<'py>) -> PyResult<Option<(Bound<'py, PyBytes>, IpAddr)>> {
        match self.receive(py, None) {
            Err(error) if error.is_instance_of::<ChannelClosedError>(py) => Ok(None),
            result => result.map(Some),
        }
    }
}

fn ip_version(object: &Bound<'_, PyAny>) -> PyResult<u8> {
    match object.extract::<UInt<u8, 8>>()?.check() {
        Ok(Some(version @ (4 | 6))) => Ok(version),
        _ => Err(PyValueError::new_err("version must be 4 or 6")),
    }
}

/// Linux and macOS open such a channel, but no ping ever reaches it.
fn check_icmp(protocol: IpNextHeaderProtocol, version: u8) -> PyResult<()> {
    let message = match (protocol, version) {
        (IpNextHeaderProtocols::Icmp, 6) => {
            "ICMP is for IP version 4: pass version=4, or IPProtocol.ICMPV6 for IPv6"
        }
        (IpNextHeaderProtocols::Icmpv6, 4) => {
            "ICMPv6 is for IP version 6: pass version=6, or IPProtocol.ICMP for IPv4"
        }
        _ => return Ok(()),
    };
    Err(PyValueError::new_err(message))
}

/// The system would ignore the option without an error.
fn in_the_packet(name: &str) -> PyErr {
    PyValueError::new_err(format!(
        "{name} has no effect with whole_packets: set it in the packet"
    ))
}

fn valid_ttl(ttl: UInt<u8, 8>) -> PyResult<u8> {
    match ttl.check() {
        Ok(Some(ttl @ 1..)) => Ok(ttl),
        _ => Err(PyValueError::new_err("ttl must be between 1 and 255")),
    }
}

fn valid<I: Input>(name: &str, input: I) -> PyResult<I::Value> {
    match input.check() {
        Ok(Some(value)) => Ok(value),
        Ok(None) => Err(PyValueError::new_err(format!("{name} is missing"))),
        Err(problem) => Err(PyValueError::new_err(format!("{name} {problem}"))),
    }
}

/// Where a packet goes. pnet has no way to pass on an IPv6 zone, which picks
/// the interface, so an address with a zone is an error.
struct Destination {
    address: AddressInput<IpAddr>,
    has_zone: bool,
}

impl<'py> FromPyObject<'_, 'py> for Destination {
    type Error = PyErr;

    const INPUT_TYPE: PyStaticExpr = <AddressInput<IpAddr> as FromPyObject<'_, '_>>::INPUT_TYPE;

    fn extract(object: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        Ok(Self {
            address: AddressInput::extract(object)?,
            has_zone: object.str()?.to_cow()?.contains('%'),
        })
    }
}

impl Destination {
    fn check(self, version: u8) -> PyResult<IpAddr> {
        if self.has_zone {
            let message = "destination must not have an IPv6 zone, which pnet does not support";
            return Err(PyValueError::new_err(message));
        }
        let address = valid("destination", self.address)?;
        if address.is_ipv4() != (version == 4) {
            return Err(PyValueError::new_err(format!(
                "destination must be an IPv{version} address like the channel, got {address}"
            )));
        }
        Ok(address)
    }
}

/// Bytes that pnet sends as they are.
struct Raw<'a>(&'a [u8]);

impl Packet for Raw<'_> {
    fn packet(&self) -> &[u8] {
        self.0
    }

    fn payload(&self) -> &[u8] {
        self.0
    }
}

fn write(
    sender: &mut TransportSender,
    limit: Duration,
    data: &[u8],
    destination: IpAddr,
) -> io::Result<Option<()>> {
    if !ready(sender.socket.fd, libc::POLLOUT, limit)? {
        return Ok(None);
    }
    let sent = unless_blocked(sender.send_to(Raw(data), destination))?;
    Ok(sent.map(drop))
}

fn receive<'py>(
    py: Python<'py>,
    receiver: &Direction<TransportReceiver>,
    timeout: Option<f64>,
) -> PyResult<(Bound<'py, PyBytes>, IpAddr)> {
    let (data, source) = receiver.wait(py, timeout, read)?;
    let data = data
        .ok_or_else(|| packet_error(format!("received a malformed IPv4 header from {source}")))?;
    Ok((PyBytes::new(py, &data), source))
}

/// The bytes are missing if the IPv4 header of the packet is malformed.
type Received = (Option<Vec<u8>>, IpAddr);

fn read(receiver: &mut TransportReceiver, limit: Duration) -> io::Result<Option<Received>> {
    if !ready(receiver.socket.fd, libc::POLLIN, limit)? {
        return Ok(None);
    }
    // SAFETY: The system fills in this plain C struct, for which zeros are valid.
    let mut source = unsafe { mem::zeroed() };
    let result = pnet_sys::recv_from(receiver.socket.fd, &mut receiver.buffer, &mut source);
    let Some(length) = unless_blocked(result)? else {
        return Ok(None);
    };
    let source = pnet_sys::sockaddr_to_addr(&source, mem::size_of_val(&source))?.ip();
    let packet = &mut receiver.buffer[..length];
    let data = match receiver.channel_type {
        // The system includes the header for IPv4, but not for IPv6.
        Layer4(Ipv6(_)) => Some(packet.to_vec()),
        Layer4(Ipv4(_)) => ipv4_header_length(packet).map(|length| packet[length..].to_vec()),
        Layer3(_) => ipv4_header_length(packet).map(|_| {
            if cfg!(target_os = "macos") {
                restore_ipv4_header(packet);
            }
            packet.to_vec()
        }),
    };
    Ok(Some((data, source)))
}

/// None if the header is malformed or longer than the packet.
fn ipv4_header_length(packet: &[u8]) -> Option<usize> {
    let header = Ipv4Packet::new(packet)?;
    let length = usize::from(header.get_header_length()) * 4;
    let valid = Ipv4Packet::minimum_packet_size()..=packet.len();
    (header.get_version() == 4 && valid.contains(&length)).then_some(length)
}

/// Undoes what macOS does to the header of a packet that arrives. It takes the
/// size of the header off the total length, and stores the length and the flags
/// with the fragment offset in the byte order of the computer.
fn restore_ipv4_header(packet: &mut [u8]) {
    let field = |start: usize| [packet[start], packet[start + 1]];
    let (length, flags) = (field(2), field(6));
    if usize::from(u16::from_be_bytes(length)) == packet.len() {
        return;
    }
    // No IPv4 packet is longer than the largest number.
    let length = u16::try_from(packet.len()).unwrap_or(u16::MAX);
    packet[2..4].copy_from_slice(&length.to_be_bytes());
    packet[6..8].copy_from_slice(&u16::from_ne_bytes(flags).to_be_bytes());
}

/// The space or the packet that `ready` saw can be gone again.
fn unless_blocked<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
        result => result.map(Some),
    }
}

fn set_ttl(socket: &FileDesc, version: u8, ttl: u8) -> io::Result<()> {
    // The system has another value for multicast, which is 1 at first.
    let (level, options) = match version {
        4 => (libc::IPPROTO_IP, [libc::IP_TTL, libc::IP_MULTICAST_TTL]),
        _ => (
            libc::IPPROTO_IPV6,
            [libc::IPV6_UNICAST_HOPS, libc::IPV6_MULTICAST_HOPS],
        ),
    };
    options
        .into_iter()
        .try_for_each(|option| set_option(socket, level, option, ttl.into()))
}

/// ECN is the lower part of a byte. Its upper part becomes 0, the default.
fn set_ecn(socket: &FileDesc, version: u8, ecn: u8) -> io::Result<()> {
    match version {
        4 => set_option(socket, libc::IPPROTO_IP, libc::IP_TOS, ecn.into()),
        _ => set_option(socket, libc::IPPROTO_IPV6, libc::IPV6_TCLASS, ecn.into()),
    }
}

/// Used instead of pnet's setters. They close the socket if the system refuses
/// a value, and pnet closes the same number again later. By then it can belong
/// to a file that another thread opened.
fn set_option(
    socket: &FileDesc,
    level: libc::c_int,
    option: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    let size = mem::size_of_val(&value) as libc::socklen_t;
    // SAFETY: The pointer is valid for the size that the call gets.
    match unsafe { libc::setsockopt(socket.fd, level, option, (&raw const value).cast(), size) } {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

/// Keeps the socket from blocking, from staying open in child processes, and
/// from dropping large packets.
fn prepare(socket: &Arc<FileDesc>) -> io::Result<()> {
    let set = |command, value: libc::c_int| {
        // SAFETY: These commands take an integer, and the socket is open.
        match unsafe { libc::fcntl(socket.fd, command, value) } {
            -1 => Err(io::Error::last_os_error()),
            result => Ok(result),
        }
    };
    let status = set(libc::F_GETFL, 0)?;
    set(libc::F_SETFL, status | libc::O_NONBLOCK)?;
    set(libc::F_SETFD, libc::FD_CLOEXEC)?;
    if cfg!(target_os = "macos") {
        set_option(socket, libc::SOL_SOCKET, libc::SO_RCVBUF, MACOS_QUEUE_SIZE)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channels::testing::attach;
    use crate::support::errors::PacketError;
    use pnet::packet::ip::IpNextHeaderProtocols::Test1;
    use pnet::transport::TransportChannelType;
    use pyo3::exceptions::PyTimeoutError;
    use pyo3::types::PyString;
    use std::net::UdpSocket;
    use std::os::fd::IntoRawFd;
    use std::time::Instant;

    const LOCALHOST: &str = "127.0.0.1";

    /// A receiver on a UDP socket, which needs no root, and a socket that is
    /// connected to it. What arrives there stands for what a raw socket gives.
    fn receiver(kind: TransportChannelType) -> (Direction<TransportReceiver>, UdpSocket) {
        let ours = UdpSocket::bind((LOCALHOST, 0)).unwrap();
        let theirs = UdpSocket::bind((LOCALHOST, 0)).unwrap();
        theirs.connect(ours.local_addr().unwrap()).unwrap();
        let fd = ours.into_raw_fd();
        let socket = Arc::new(FileDesc { fd });
        if cfg!(target_os = "macos") {
            // The default for raw sockets. UDP sockets have more.
            set_option(&socket, libc::SOL_SOCKET, libc::SO_RCVBUF, 8192).unwrap();
        }
        prepare(&socket).unwrap();
        let receiver = TransportReceiver {
            socket,
            buffer: vec![0; BUFFER_SIZE],
            channel_type: kind,
        };
        (Direction::new(receiver), theirs)
    }

    fn ipv4_header(words: u8) -> Vec<u8> {
        let mut header = vec![0; usize::from(words) * 4];
        header[0] = 0x40 | words;
        header
    }

    #[test]
    fn receives_ipv6_packets_as_they_are() {
        let (receiver, sender) = receiver(Layer4(Ipv6(Test1)));
        let source: IpAddr = LOCALHOST.parse().unwrap();
        for data in [&b"hello"[..], b""] {
            sender.send(data).unwrap();
            let received = attach(|py| receiver.wait(py, Some(5.0), read)).unwrap();
            assert_eq!(received, (Some(data.to_vec()), source));
        }
    }

    #[test]
    fn removes_the_ipv4_header_with_its_options() {
        let (receiver, sender) = receiver(Layer4(Ipv4(Test1)));
        for words in [5, 6, 15] {
            for data in [&b"hello"[..], b""] {
                sender.send(&[&ipv4_header(words), data].concat()).unwrap();
                let received = attach(|py| receiver.wait(py, Some(5.0), read)).unwrap();
                assert_eq!(received.0.as_deref(), Some(data), "{words}");
            }
        }
    }

    #[test]
    fn restores_the_header_of_a_whole_packet_on_macos() {
        // A ping reply with the "don't fragment" flag.
        let mut sent = vec![0x45, 0, 0, 0, 0x12, 0x34, 0x40, 0, 64, 1, 0, 0];
        sent.extend([127, 0, 0, 1, 127, 0, 0, 1]);
        // Lengths of 257 and 514 have the same bytes in both orders.
        for length in [20_u16, 46, 256, 257, 276, 277, 514, 534, 8192, 65_535] {
            sent.resize(length.into(), 7);
            sent[2..4].copy_from_slice(&length.to_be_bytes());

            let mut received = sent.clone();
            received[2..4].copy_from_slice(&(length - 20).to_ne_bytes());
            received[6..8].copy_from_slice(&0x4000_u16.to_ne_bytes());
            restore_ipv4_header(&mut received);
            assert_eq!(received, sent, "{length}");

            restore_ipv4_header(&mut received);
            assert_eq!(received, sent, "{length}, already right");
        }
    }

    #[test]
    fn returns_whole_packets_with_their_header() {
        let (receiver, sender) = receiver(Layer3(Test1));
        let mut packet = [&ipv4_header(6)[..], b"hello"].concat();
        packet[3] = 29;
        attach(|py| {
            for wrong in [&packet[..19], &packet[..23], b""] {
                sender.send(wrong).unwrap();
                let error = receive(py, &receiver, Some(5.0)).unwrap_err();
                assert!(error.is_instance_of::<PacketError>(py), "{wrong:?}");
            }
            sender.send(&packet).unwrap();
            let (data, _) = receive(py, &receiver, Some(5.0)).unwrap();
            assert_eq!(data.as_bytes(), packet);
        });
    }

    #[test]
    fn a_malformed_ipv4_header_leaves_the_channel_usable() {
        let (receiver, sender) = receiver(Layer4(Ipv4(Test1)));
        let mut version_6 = ipv4_header(5);
        version_6[0] = 0x65;
        let mut too_short = ipv4_header(5);
        too_short[0] = 0x44;
        let mut beyond_the_end = ipv4_header(5);
        beyond_the_end[0] = 0x46;
        let malformed = [
            vec![],
            ipv4_header(5)[..19].to_vec(),
            version_6,
            too_short,
            beyond_the_end,
        ];
        attach(|py| {
            for packet in malformed {
                sender.send(&packet).unwrap();
                let error = receive(py, &receiver, Some(5.0)).unwrap_err();
                assert!(error.is_instance_of::<PacketError>(py), "{packet:?}");
                assert_eq!(
                    error.value(py).to_string(),
                    "received a malformed IPv4 header from 127.0.0.1"
                );
            }
            sender
                .send(&[&ipv4_header(5)[..], b"fine"].concat())
                .unwrap();
            let (data, _) = receive(py, &receiver, Some(5.0)).unwrap();
            assert_eq!(data.as_bytes(), b"fine");
        });
    }

    #[test]
    fn receives_a_packet_that_is_larger_than_the_default_queue_of_macos() {
        let (receiver, sender) = receiver(Layer4(Ipv6(Test1)));
        // macOS counts the address of the sender too. UDP allows 9216 bytes.
        for length in [8176, 8177, 8192, 9216] {
            sender.send(&vec![7; length]).unwrap();
            let received = attach(|py| receiver.wait(py, Some(5.0), read)).unwrap();
            assert_eq!(received.0.map(|data| data.len()), Some(length));
        }
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn a_queue_that_cannot_grow_is_an_error() {
        // The system refuses the option for a file that is no socket.
        let fd = std::fs::File::open("/dev/null").unwrap().into_raw_fd();
        let error = prepare(&Arc::new(FileDesc { fd })).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOTSOCK));
    }

    #[test]
    fn waits_for_the_whole_timeout_without_a_busy_loop() {
        let (receiver, _sender) = receiver(Layer4(Ipv6(Test1)));
        attach(|py| {
            for timeout in [0.0, 0.0105, 0.25] {
                let wait = || {
                    let mut steps = 0;
                    let start = Instant::now();
                    let error = receiver
                        .wait(py, Some(timeout), |receiver, limit| {
                            steps += 1;
                            read(receiver, limit)
                        })
                        .unwrap_err();
                    let elapsed = start.elapsed().as_secs_f64();
                    assert!(error.is_instance_of::<PyTimeoutError>(py));
                    assert!(elapsed >= timeout, "{elapsed} of {timeout} seconds");
                    assert!(steps <= 5, "{steps} steps for {timeout} seconds");
                    elapsed - timeout
                };
                // CI machines can stall, but hardly three times in a row.
                let on_time = (0..3).any(|_| wait() < 0.5);
                assert!(on_time, "{timeout} seconds: late three times");
            }
        });
    }

    fn option(socket: &FileDesc, level: libc::c_int, option: libc::c_int) -> libc::c_int {
        let mut value = -1;
        let mut size = mem::size_of_val(&value) as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                socket.fd,
                level,
                option,
                (&raw mut value).cast(),
                &raw mut size,
            )
        };
        assert_eq!(result, 0, "{}", io::Error::last_os_error());
        value
    }

    #[test]
    fn the_ttl_and_ecn_reach_every_option_of_the_socket() {
        use libc::{IP_MULTICAST_TTL, IP_TOS, IP_TTL, IPPROTO_IP};
        use libc::{IPPROTO_IPV6, IPV6_MULTICAST_HOPS, IPV6_TCLASS, IPV6_UNICAST_HOPS};
        for (version, address, level, ttls, ecn) in [
            (4, LOCALHOST, IPPROTO_IP, [IP_TTL, IP_MULTICAST_TTL], IP_TOS),
            (
                6,
                "::1",
                IPPROTO_IPV6,
                [IPV6_UNICAST_HOPS, IPV6_MULTICAST_HOPS],
                IPV6_TCLASS,
            ),
        ] {
            let fd = UdpSocket::bind((address, 0)).unwrap().into_raw_fd();
            let socket = FileDesc { fd };
            for value in [1, 2, 3] {
                set_ttl(&socket, version, 252 + value).unwrap();
                set_ecn(&socket, version, value).unwrap();
                for ttl in ttls {
                    assert_eq!(option(&socket, level, ttl), 252 + i32::from(value));
                }
                assert_eq!(option(&socket, level, ecn), i32::from(value));
            }
        }
    }

    #[test]
    fn a_refused_option_leaves_the_socket_open() {
        let (receiver, sender) = receiver(Layer4(Ipv6(Test1)));
        attach(|py| {
            let refused = receiver.wait(py, None, |receiver, _| {
                set_option(&receiver.socket, libc::IPPROTO_IP, -1, 1).map(Some)
            });
            let errno = refused.unwrap_err().value(py).getattr("errno").unwrap();
            assert_eq!(errno.extract::<i32>().unwrap(), libc::ENOPROTOOPT);

            sender.send(b"still open").unwrap();
            let received = receiver.wait(py, Some(5.0), read).unwrap();
            assert_eq!(received.0.as_deref(), Some(&b"still open"[..]));
        });
    }

    #[test]
    fn a_destination_needs_the_version_of_the_channel_and_no_zone() {
        attach(|py| {
            let check = |address: &Bound<'_, PyAny>, version| {
                Destination::extract(address.as_borrowed())?.check(version)
            };
            let ip_address = py
                .import("ipaddress")
                .unwrap()
                .getattr("ip_address")
                .unwrap();
            for (address, version, problem) in [
                ("192.0.2.1", 4, None),
                ("2001:db8::1", 6, None),
                (
                    "192.0.2.1",
                    6,
                    Some("must be an IPv6 address like the channel"),
                ),
                (
                    "2001:db8::1",
                    4,
                    Some("must be an IPv4 address like the channel"),
                ),
                ("fe80::1%1", 6, Some("must not have an IPv6 zone")),
            ] {
                let text = PyString::new(py, address).into_any();
                for given in [ip_address.call1((address,)).unwrap(), text] {
                    match (check(&given, version), problem) {
                        (Ok(found), None) => assert_eq!(found.to_string(), address),
                        (Err(error), Some(problem)) => {
                            assert!(error.is_instance_of::<PyValueError>(py));
                            assert!(error.to_string().contains(problem), "{error}");
                        }
                        (result, _) => panic!("{address}, version {version}: {result:?}"),
                    }
                }
            }
            let name = PyString::new(py, "localhost").into_any();
            let error = check(&name, 4).unwrap_err();
            assert_eq!(
                error.value(py).to_string(),
                "destination must be an IP address"
            );
        });
    }
}
