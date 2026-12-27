//! Packet classes. Each one is a single `packet!` declaration.

#[macro_use]
mod declare;

mod build;

pub mod arp;
pub mod ethernet;
pub mod icmp;
pub mod icmpv6;
pub mod ipv4;
pub mod ipv6;
pub mod tcp;
pub mod udp;
pub mod vlan;
