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

use super::{ADDRESSES, HEADER, is_not_ready, with_header};

/// How long pnet waits in each call. It fixes this time when it opens the
/// device, so that a wait can end this much too late.
const STEP: Duration = Duration::from_millis(20);

/// Size of the buffer that collects frames until they are read. It is the largest
/// one that every version of macOS accepts, and libpcap uses it too.
const SYSTEM_BUFFER: usize = 524_288;

/// Link types. With `DLT_NULL`, as on `lo0`, a frame starts with a number for its
/// protocol, which pnet replaces.
const DLT_NULL: c_uint = 0;
const DLT_EN10MB: c_uint = 1;

pub struct Sender {
    pnet: Box<dyn DataLinkSender>,
    has_header: bool,
}

pub struct Receiver {
    pnet: Box<dyn DataLinkReceiver>,
    has_header: bool,
    longest: usize,
}

pub fn open(
    interface: &NetworkInterface,
    read_buffer_size: usize,
) -> io::Result<(Sender, Receiver)> {
    let has_header = has_header(link_type(interface)?)?;
    let config = Config {
        read_buffer_size: SYSTEM_BUFFER,
        write_buffer_size: 0,
        read_timeout: Some(STEP),
        write_timeout: Some(STEP),
        ..Config::default()
    };
    match datalink::channel(interface, config)? {
        Channel::Ethernet(sender, receiver) => Ok((
            Sender {
                pnet: sender,
                has_header,
            },
            Receiver {
                pnet: receiver,
                has_header,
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

/// Whether frames start with an Ethernet header. pnet takes every type but
/// `DLT_NULL` for Ethernet, also the bare IP packets of some VPN interfaces.
fn has_header(link_type: c_uint) -> io::Result<bool> {
    match link_type {
        DLT_EN10MB => Ok(true),
        DLT_NULL => Ok(false),
        other => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("py-pnet does not support interfaces of link type {other} on macOS"),
        )),
    }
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
        if !self.has_header && frame[ADDRESSES..HEADER] != EtherTypes::Ipv4.0.to_be_bytes() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "on macOS, an interface without a link header sends only IPv4 packets",
            ));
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
    pub fn receive(&mut self, _: Duration) -> io::Result<Option<Vec<u8>>> {
        let mut frame = match self.pnet.next() {
            Ok(frame) if self.has_header => frame.to_vec(),
            // pnet puts only 12 zero bytes in front of the packet, which is an
            // Ethernet header without its EtherType.
            Ok(frame) => with_header(&frame[ADDRESSES..]),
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
        assert!(has_header(DLT_EN10MB).unwrap());
        assert!(!has_header(DLT_NULL).unwrap());
        // PPP, bare IP packets, the firewall log and Wi-Fi in monitor mode.
        for link_type in [9, 12, 117, 127] {
            let error = has_header(link_type).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert!(
                error.to_string().contains(&link_type.to_string()),
                "{error}"
            );
        }
    }

    #[test]
    fn a_file_number_that_pnet_cannot_use_is_an_error() {
        assert!(check_number(1023).is_ok());
        let error = check_number(1024).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
    }
}
