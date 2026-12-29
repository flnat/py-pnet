use pyo3::prelude::*;

mod captures;
mod channels;
mod packets;
mod support;

/// The compiled core of py-pnet. Import from `pnet.packet`, `pnet.datalink`,
/// `pnet.transport` or `pnet.pcap` instead.
#[pymodule]
mod _core {
    #[pymodule_export]
    use crate::captures::reader::PcapReader;
    #[pymodule_export]
    use crate::captures::writer::PcapWriter;
    #[pymodule_export]
    use crate::channels::datalink::{DatalinkChannel, Fanout, open_datalink_channel};
    #[pymodule_export]
    use crate::channels::interface::{_load_interface, NetworkInterface, interfaces};
    #[pymodule_export]
    use crate::channels::transport::{TransportChannel, open_channel};
    #[pymodule_export]
    use crate::packets::arp::ARP;
    #[pymodule_export]
    use crate::packets::declare::_load_packet;
    #[pymodule_export]
    use crate::packets::dhcp::DHCP;
    #[pymodule_export]
    use crate::packets::dns::{DNS, DNSQuery, DNSResponse};
    #[pymodule_export]
    use crate::packets::ethernet::Ethernet;
    #[pymodule_export]
    use crate::packets::flowcontrol::FlowControl;
    #[pymodule_export]
    use crate::packets::gre::GRE;
    #[pymodule_export]
    use crate::packets::icmp::{
        ICMP, ICMPDestinationUnreachable, ICMPEchoReply, ICMPEchoRequest, ICMPTimeExceeded,
    };
    #[pymodule_export]
    use crate::packets::icmpv6::{ICMPv6, ICMPv6EchoReply, ICMPv6EchoRequest};
    #[pymodule_export]
    use crate::packets::ipv4::{IPv4, IPv4Option};
    #[pymodule_export]
    use crate::packets::ipv6::IPv6;
    #[pymodule_export]
    use crate::packets::ipv6_extensions::{IPv6Extension, IPv6Fragment, IPv6Routing};
    #[pymodule_export]
    use crate::packets::ndp::{
        ICMPv6NeighborAdvert, ICMPv6NeighborSolicit, ICMPv6Redirect, ICMPv6RouterAdvert,
        ICMPv6RouterSolicit, NDPOption,
    };
    #[pymodule_export]
    use crate::packets::sll::{SLL, SLL2};
    #[pymodule_export]
    use crate::packets::tcp::{TCP, TCPOption};
    #[pymodule_export]
    use crate::packets::udp::UDP;
    #[pymodule_export]
    use crate::packets::usbpcap::USBPcap;
    #[pymodule_export]
    use crate::packets::vlan::VLAN;
    #[pymodule_export]
    use crate::packets::vxlan::VXLAN;
    #[pymodule_export]
    use crate::support::address::MACAddress;
    #[pymodule_export]
    use crate::support::errors::PacketError;

    #[pymodule_init]
    fn init() {
        crate::support::guard::install_hook();
    }
}
