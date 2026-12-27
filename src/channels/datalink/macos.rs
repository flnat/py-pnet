//! Stands in until channels work on macOS.

use std::io;
use std::time::Duration;

use pnet::datalink::NetworkInterface;

pub enum Sender {}
pub enum Receiver {}

pub fn open(_: &NetworkInterface, _: usize) -> io::Result<(Sender, Receiver)> {
    Err(io::ErrorKind::Unsupported.into())
}

impl Sender {
    pub fn send(&mut self, _: &[u8], _: Duration) -> io::Result<Option<()>> {
        match *self {}
    }
}

impl Receiver {
    pub fn receive(&mut self, _: Duration) -> io::Result<Option<Vec<u8>>> {
        match *self {}
    }
}
