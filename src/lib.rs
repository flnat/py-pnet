use pyo3::prelude::*;

mod packets;
mod support;

/// The compiled core of py-pnet. Import from `pnet.packet` instead.
#[pymodule]
mod _core {
    #[pymodule_export]
    use crate::packets::arp::ARP;
    #[pymodule_export]
    use crate::packets::ethernet::Ethernet;
    #[pymodule_export]
    use crate::packets::icmp::{
        ICMP, ICMPDestinationUnreachable, ICMPEchoReply, ICMPEchoRequest, ICMPTimeExceeded,
    };
    #[pymodule_export]
    use crate::packets::icmpv6::ICMPv6;
    #[pymodule_export]
    use crate::packets::ipv4::{IPv4, IPv4Option};
    #[pymodule_export]
    use crate::packets::ipv6::IPv6;
    #[pymodule_export]
    use crate::packets::tcp::{TCP, TCPOption};
    #[pymodule_export]
    use crate::packets::udp::UDP;
    #[pymodule_export]
    use crate::packets::vlan::VLAN;
    #[pymodule_export]
    use crate::support::address::MACAddress;
    #[pymodule_export]
    use crate::support::errors::PacketError;

    #[pymodule_init]
    fn init() {
        crate::support::guard::install_hook();
    }
}
