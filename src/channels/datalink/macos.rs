//! BPF devices. pnet opens, reads and writes them. It reports a missing
//! permission as a missing file, and gives frames without a link header a wrong
//! one, so that py-pnet looks at the interface first and corrects the frames.

use std::fs::{File, OpenOptions};
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, RawFd};
use std::time::Duration;

use libc::{c_char, c_uint};
use pnet::datalink::{self, Channel, Config, DataLinkReceiver, DataLinkSender, NetworkInterface};
use pnet::packet::ethernet::EtherTypes;

use super::{
    ADDRESSES, HEADER, LinuxOptions, is_not_ready, unknown_link, with_header, without_header,
};

/// How long pnet waits in each call. It fixes this time when it opens the
/// device, so that a wait can end this much too late.
const STEP: Duration = Duration::from_millis(20);

/// Size of the buffer that collects frames until they are read. It is the largest
/// one that every version of macOS accepts, and libpcap uses it too.
const SYSTEM_BUFFER: usize = 524_288;

/// What a frame of an interface starts with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Link {
    /// A number for the protocol, as on `lo0`. pnet replaces it.
    Null,
    Ethernet,
    /// Nothing. The interface carries bare IP packets, as `ipsec0` does. pnet takes
    /// them for Ethernet frames.
    Bare,
}

impl Link {
    fn new(link_type: c_uint) -> io::Result<Self> {
        // The numbers of `DLT_NULL`, `DLT_EN10MB` and `DLT_RAW`.
        match link_type {
            0 => Ok(Self::Null),
            1 => Ok(Self::Ethernet),
            12 => Ok(Self::Bare),
            other => Err(unknown_link(other)),
        }
    }

    /// Turns what pnet returns into a frame with an Ethernet header.
    fn complete(self, received: &[u8]) -> Vec<u8> {
        match self {
            // pnet puts only 12 zero bytes in front of the packet, which is an
            // Ethernet header without its EtherType.
            Self::Null => with_header(&received[ADDRESSES..]),
            Self::Ethernet => received.to_vec(),
            Self::Bare => with_header(received),
        }
    }

    /// Turns a frame into what pnet takes. With `Null`, pnet removes the header.
    fn prepare(self, frame: &[u8]) -> io::Result<&[u8]> {
        match self {
            Self::Null if frame[ADDRESSES..HEADER] != EtherTypes::Ipv4.0.to_be_bytes() => {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "on macOS, this interface sends only IPv4 packets",
                ))
            }
            Self::Null | Self::Ethernet => Ok(frame),
            Self::Bare => without_header(frame),
        }
    }
}

pub struct Sender {
    pnet: Box<dyn DataLinkSender>,
    link: Link,
}

pub struct Receiver {
    pnet: Box<dyn DataLinkReceiver>,
    link: Link,
    longest: usize,
}

pub fn open(
    interface: &NetworkInterface,
    read_buffer_size: usize,
    _: LinuxOptions,
) -> io::Result<(Sender, Receiver)> {
    let link = Link::new(link_type(interface)?)?;
    let config = Config {
        read_buffer_size: SYSTEM_BUFFER,
        write_buffer_size: 0,
        read_timeout: Some(STEP),
        write_timeout: Some(STEP),
        ..Config::default()
    };
    match datalink::channel(interface, config)? {
        Channel::Ethernet(sender, receiver) => Ok((
            Sender { pnet: sender, link },
            Receiver {
                pnet: receiver,
                link,
                longest: read_buffer_size,
            },
        )),
        _ => Err(io::ErrorKind::Unsupported.into()),
    }
}

/// Asks the system through a device of its own, because pnet hides the one that
/// it opens.
fn link_type(interface: &NetworkInterface) -> io::Result<c_uint> {
    let device = free_device()?;
    // The device closes at the end, and pnet then gets the same number or a lower
    // one, unless another thread opens a file at that moment.
    check_number(device.as_raw_fd())?;

    // SAFETY: all fields are numbers or pointers.
    let mut request: libc::ifreq = unsafe { mem::zeroed() };
    for (target, byte) in request.ifr_name.iter_mut().zip(interface.name.bytes()) {
        *target = byte as c_char;
    }
    let mut link_type: c_uint = 0;
    // SAFETY: both requests get a pointer to the type that they expect.
    let failed = unsafe {
        libc::ioctl(device.as_raw_fd(), libc::BIOCSETIF, &raw const request) == -1
            || libc::ioctl(device.as_raw_fd(), libc::BIOCGDLT, &raw mut link_type) == -1
    };
    if failed {
        return Err(io::Error::last_os_error());
    }
    Ok(link_type)
}

/// Opens the first device that no other program uses.
fn free_device() -> io::Result<File> {
    let mut number = 0;
    loop {
        let device = OpenOptions::new()
            .read(true)
            .write(true)
            .open(format!("/dev/bpf{number}"));
        match device {
            Err(error) if error.raw_os_error() == Some(libc::EBUSY) => number += 1,
            // macOS adds devices as needed, up to a limit.
            Err(error) if number > 0 && error.kind() == io::ErrorKind::NotFound => {
                return Err(io::Error::from_raw_os_error(libc::EBUSY));
            }
            device => return device,
        }
    }
}

/// pnet ends the whole process if the number of its file does not fit into an
/// `fd_set`.
fn check_number(file: RawFd) -> io::Result<()> {
    if file as usize >= libc::FD_SETSIZE {
        return Err(io::Error::from_raw_os_error(libc::EMFILE));
    }
    Ok(())
}

impl Sender {
    pub fn send(&mut self, frame: &[u8], _: Duration) -> io::Result<Option<()>> {
        let frame = self.link.prepare(frame)?;
        // pnet returns nothing only from `build_and_send`.
        match self.pnet.send_to(frame, None).unwrap_or(Ok(())) {
            Ok(()) => Ok(Some(())),
            Err(error) if is_not_ready(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

impl Receiver {
    pub fn receive(&mut self, _: Duration) -> io::Result<Option<Vec<u8>>> {
        let mut frame = match self.pnet.next() {
            Ok(received) => self.link.complete(received),
            Err(error) if is_not_ready(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        frame.truncate(self.longest);
        Ok(Some(frame))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_link_types_are_supported() {
        for (link_type, link) in [(0, Link::Null), (1, Link::Ethernet), (12, Link::Bare)] {
            assert_eq!(Link::new(link_type).unwrap(), link);
        }
        // PPP, the firewall log and Wi-Fi in monitor mode.
        for link_type in [9, 117, 127] {
            let error = Link::new(link_type).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert!(
                error.to_string().contains(&link_type.to_string()),
                "{error}"
            );
        }
    }

    #[test]
    fn each_link_type_has_its_own_frames() {
        let packet = [0x60, 1, 2];
        let frame = with_header(&packet);
        let from_pnet = [&[0; 12][..], &packet].concat();
        assert_eq!(Link::Null.complete(&from_pnet), frame);
        assert_eq!(Link::Ethernet.complete(&frame), frame);
        assert_eq!(Link::Bare.complete(&packet), frame);

        assert_eq!(Link::Ethernet.prepare(&frame).unwrap(), frame);
        assert_eq!(Link::Bare.prepare(&frame).unwrap(), packet);
        let ipv4 = with_header(&[0x45, 1, 2]);
        assert_eq!(Link::Null.prepare(&ipv4).unwrap(), ipv4);
        for (link, refused) in [(Link::Null, &frame), (Link::Bare, &vec![0; 60])] {
            let error = link.prepare(refused).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        }
    }

    #[test]
    fn a_file_number_that_pnet_cannot_use_is_an_error() {
        assert!(check_number(1023).is_ok());
        let error = check_number(1024).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
    }
}
