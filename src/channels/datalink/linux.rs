//! Packet sockets. pnet sets them up and sends. It loses the VLAN tag of a
//! received frame, so that receiving happens here.

use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::time::Duration;

use libc::c_int;
use pnet::datalink::{self, Channel, Config, DataLinkReceiver, DataLinkSender, NetworkInterface};

use crate::channels::wait::ready;

/// Size of the two hardware addresses, which come before a VLAN tag.
const ADDRESSES: usize = 12;

pub struct Sender {
    pnet: Box<dyn DataLinkSender>,
    socket: RawFd,
}

pub struct Receiver {
    /// Keeps the socket open.
    _pnet: Box<dyn DataLinkReceiver>,
    socket: RawFd,
    buffer: Vec<u8>,
}

pub fn open(
    interface: &NetworkInterface,
    read_buffer_size: usize,
) -> io::Result<(Sender, Receiver)> {
    // From here on pnet closes the socket, also if it fails.
    let socket = packet_socket()?.into_raw_fd();
    let config = Config {
        read_buffer_size: 0,
        write_buffer_size: 0,
        write_timeout: Some(Duration::ZERO),
        socket_fd: Some(socket),
        ..Config::default()
    };
    match datalink::channel(interface, config)? {
        Channel::Ethernet(sender, receiver) => Ok((
            Sender {
                pnet: sender,
                socket,
            },
            Receiver {
                _pnet: receiver,
                socket,
                buffer: vec![0; read_buffer_size],
            },
        )),
        _ => Err(io::ErrorKind::Unsupported.into()),
    }
}

/// A socket that receives nothing yet, and will report VLAN tags.
fn packet_socket() -> io::Result<OwnedFd> {
    // SAFETY: plain system calls. The new socket belongs to nobody else.
    unsafe {
        let socket = libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0);
        if socket == -1 {
            return Err(io::Error::last_os_error());
        }
        let socket = OwnedFd::from_raw_fd(socket);
        let on: c_int = 1;
        let result = libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_PACKET,
            libc::PACKET_AUXDATA,
            (&raw const on).cast(),
            mem::size_of_val(&on) as libc::socklen_t,
        );
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(socket)
    }
}

impl Sender {
    pub fn send(&mut self, frame: &[u8], limit: Duration) -> io::Result<Option<()>> {
        if !ready(self.socket, libc::POLLOUT, limit)? {
            return Ok(None);
        }
        // pnet returns nothing only from `build_and_send`.
        match self.pnet.send_to(frame, None).unwrap_or(Ok(())) {
            Ok(()) => Ok(Some(())),
            Err(error) if is_not_ready(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

impl Receiver {
    pub fn receive(&mut self, limit: Duration) -> io::Result<Option<Vec<u8>>> {
        if !ready(self.socket, libc::POLLIN, limit)? {
            return Ok(None);
        }
        let mut data = libc::iovec {
            iov_base: self.buffer.as_mut_ptr().cast(),
            iov_len: self.buffer.len(),
        };
        // Aligned like a `cmsghdr`, with more room than the VLAN tag needs.
        let mut control = [0_u64; 16];
        // SAFETY: all fields are numbers or pointers.
        let mut message: libc::msghdr = unsafe { mem::zeroed() };
        message.msg_iov = &raw mut data;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = mem::size_of_val(&control) as _;

        // SAFETY: the pointers and sizes in `message` belong together.
        let length = unsafe { libc::recvmsg(self.socket, &raw mut message, 0) };
        let Ok(length) = usize::try_from(length) else {
            let error = io::Error::last_os_error();
            return if is_not_ready(&error) {
                Ok(None)
            } else {
                Err(error)
            };
        };
        let mut frame = self.buffer[..length].to_vec();
        if length >= ADDRESSES {
            frame.splice(
                ADDRESSES..ADDRESSES,
                vlan_tag(&message).into_iter().flatten(),
            );
            frame.truncate(self.buffer.len());
        }
        Ok(Some(frame))
    }
}

/// Another thread or channel took the frame or the space first.
fn is_not_ready(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// The outer VLAN tag, which Linux takes out of every received frame.
fn vlan_tag(message: &libc::msghdr) -> Option<[u8; 4]> {
    // SAFETY: the system filled in `message`, and the macros stay inside of it.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(message);
        while let Some(current) = header.as_ref() {
            if (current.cmsg_level, current.cmsg_type) == (libc::SOL_PACKET, libc::PACKET_AUXDATA) {
                let data = libc::CMSG_DATA(header).cast::<libc::tpacket_auxdata>();
                let data = data.read_unaligned();
                if data.tp_status & libc::TP_STATUS_VLAN_VALID == 0 {
                    return None;
                }
                let kind = if data.tp_status & libc::TP_STATUS_VLAN_TPID_VALID == 0 {
                    libc::ETH_P_8021Q as u16
                } else {
                    data.tp_vlan_tpid
                };
                let ([a, b], [c, d]) = (kind.to_be_bytes(), data.tp_vlan_tci.to_be_bytes());
                return Some([a, b, c, d]);
            }
            header = libc::CMSG_NXTHDR(message, header);
        }
        None
    }
}
