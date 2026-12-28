//! Packet sockets. pnet sets them up and sends. It loses the VLAN tag of a
//! received frame, so that receiving happens here.

use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::time::Duration;

use libc::{c_char, c_int};
use pnet::datalink::{
    self, Channel, ChannelType, Config, DataLinkReceiver, DataLinkSender, NetworkInterface,
};

use super::{ADDRESSES, LinuxOptions, is_not_ready, unknown_link, with_header, without_header};
use crate::channels::wait::ready;

/// What a frame starts with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Link {
    Ethernet,
    /// Nothing. The interface carries bare IP packets, as `tun` and WireGuard do.
    Bare,
    /// Nothing, because Linux takes the header away for a channel with an
    /// ethertype.
    Removed,
}

impl Link {
    fn new(link_type: u16) -> io::Result<Self> {
        match link_type {
            libc::ARPHRD_ETHER | libc::ARPHRD_LOOPBACK => Ok(Self::Ethernet),
            libc::ARPHRD_NONE => Ok(Self::Bare),
            other => Err(unknown_link(other)),
        }
    }
}

pub struct Sender {
    pnet: Box<dyn DataLinkSender>,
    socket: RawFd,
    link: Link,
}

pub struct Receiver {
    /// Keeps the socket open.
    _pnet: Box<dyn DataLinkReceiver>,
    socket: RawFd,
    link: Link,
    buffer: Vec<u8>,
}

pub fn open(
    interface: &NetworkInterface,
    read_buffer_size: usize,
    options: LinuxOptions,
) -> io::Result<(Sender, Receiver)> {
    let (channel_type, kind) = match options.ethertype {
        None => (ChannelType::Layer2, libc::SOCK_RAW),
        Some(ethertype) => (ChannelType::Layer3(ethertype), libc::SOCK_DGRAM),
    };
    let socket = match options.socket_fd {
        None => packet_socket(kind)?,
        Some(socket) => duplicate(socket, kind)?,
    };
    let link = match options.ethertype {
        None => Link::new(link_type(&socket, interface)?)?,
        Some(_) => Link::Removed,
    };
    report_vlan_tags(&socket)?;
    // From here on pnet closes the socket, also if it fails.
    let socket = socket.into_raw_fd();
    let config = Config {
        read_buffer_size: 0,
        write_buffer_size: 0,
        write_timeout: Some(Duration::ZERO),
        channel_type,
        linux_fanout: options.fanout,
        promiscuous: options.promiscuous.unwrap_or(true),
        socket_fd: Some(socket),
        ..Config::default()
    };
    match datalink::channel(interface, config)? {
        Channel::Ethernet(sender, receiver) => Ok((
            Sender {
                pnet: sender,
                socket,
                link,
            },
            Receiver {
                _pnet: receiver,
                socket,
                link,
                buffer: vec![0; read_buffer_size],
            },
        )),
        _ => Err(io::ErrorKind::Unsupported.into()),
    }
}

/// A socket that receives nothing yet.
fn packet_socket(kind: c_int) -> io::Result<OwnedFd> {
    // SAFETY: a plain system call. The new socket belongs to nobody else.
    unsafe {
        match libc::socket(libc::AF_PACKET, kind | libc::SOCK_CLOEXEC, 0) {
            -1 => Err(io::Error::last_os_error()),
            socket => Ok(OwnedFd::from_raw_fd(socket)),
        }
    }
}

/// A second number for the caller's socket, because pnet closes the one that it
/// gets.
fn duplicate(socket: RawFd, kind: c_int) -> io::Result<OwnedFd> {
    let mut found: c_int = 0;
    let mut size = mem::size_of_val(&found) as libc::socklen_t;
    // SAFETY: the pointers and the size belong together. The new number belongs
    // to nobody else.
    let socket = unsafe {
        let result = libc::getsockopt(
            socket,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&raw mut found).cast(),
            &raw mut size,
        );
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        match libc::fcntl(socket, libc::F_DUPFD_CLOEXEC, 0) {
            -1 => return Err(io::Error::last_os_error()),
            socket => OwnedFd::from_raw_fd(socket),
        }
    };
    if found != kind {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket_fd must have the type SOCK_RAW, or SOCK_DGRAM together with ethertype",
        ));
    }
    Ok(socket)
}

fn link_type(socket: &OwnedFd, interface: &NetworkInterface) -> io::Result<u16> {
    // SAFETY: all fields are numbers or pointers.
    let mut request: libc::ifreq = unsafe { mem::zeroed() };
    for (target, byte) in request.ifr_name.iter_mut().zip(interface.name.bytes()) {
        *target = byte as c_char;
    }
    // SAFETY: the system fills in the hardware address, whose family is the type.
    unsafe {
        let result = libc::ioctl(
            socket.as_raw_fd(),
            libc::SIOCGIFHWADDR as _,
            &raw mut request,
        );
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(request.ifr_ifru.ifru_hwaddr.sa_family)
    }
}

fn report_vlan_tags(socket: &OwnedFd) -> io::Result<()> {
    let on: c_int = 1;
    // SAFETY: the pointer and the size belong together.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_PACKET,
            libc::PACKET_AUXDATA,
            (&raw const on).cast(),
            mem::size_of_val(&on) as libc::socklen_t,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl Sender {
    pub fn send(&mut self, frame: &[u8], limit: Duration) -> io::Result<Option<()>> {
        let frame = match self.link {
            Link::Ethernet => frame,
            Link::Bare => without_header(frame)?,
            // pnet would send the packet to the hardware address of this computer.
            Link::Removed => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "a channel with an ethertype only receives",
                ));
            }
        };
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
        let data = &self.buffer[..length];
        let mut frame = match self.link {
            Link::Ethernet if length >= ADDRESSES => {
                let (addresses, rest) = data.split_at(ADDRESSES);
                let tag = vlan_tag(&message);
                [addresses, tag.as_ref().map_or(&[], |tag| &tag[..]), rest].concat()
            }
            Link::Bare => with_header(data),
            Link::Ethernet | Link::Removed => data.to_vec(),
        };
        frame.truncate(self.buffer.len());
        Ok(Some(frame))
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_link_types_are_supported() {
        for (link_type, link) in [
            (1, Link::Ethernet),
            (772, Link::Ethernet),
            (65534, Link::Bare),
        ] {
            assert_eq!(Link::new(link_type).unwrap(), link);
        }
        // InfiniBand, PPP, a SIT tunnel and Wi-Fi in monitor mode.
        for link_type in [32, 512, 776, 803] {
            let error = Link::new(link_type).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert!(
                error.to_string().contains(&link_type.to_string()),
                "{error}"
            );
        }
    }
}
