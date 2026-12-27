"""Parse, build and edit network packets, one layer at a time.

>>> frame = Ethernet.parse(data)
>>> packet = IPv4.parse(frame.payload)
>>> segment = TCP.parse(packet.payload)
>>> segment.destination
443

Building fills in lengths and the checksums that need no IP addresses. Packets
never change: ``replace`` returns a copy.

>>> segment = TCP(source=50000, destination=443, flags=TCPFlags.SYN)
>>> packet = IPv4(
...     source="192.0.2.1",
...     destination="192.0.2.2",
...     next_level_protocol=IPProtocol.TCP,
...     payload=segment.with_checksum("192.0.2.1", "192.0.2.2"),
... )
>>> packet.replace(ttl=1).ttl
1
"""

from pnet._constants import (
    ARPHardwareType,
    ARPOperation,
    ClassOfService,
    DHCPHardwareType,
    DHCPOperation,
    EtherType,
    FlowControlOpcode,
    ICMPDestinationUnreachableCode,
    ICMPEchoCode,
    ICMPTimeExceededCode,
    ICMPType,
    ICMPv6EchoCode,
    ICMPv6NeighborAdvertFlags,
    ICMPv6RouterAdvertFlags,
    ICMPv6Type,
    IPProtocol,
    IPv4Flags,
    IPv4OptionNumber,
    NDPCode,
    NDPOptionType,
    TCPFlags,
    TCPOptionNumber,
)
from pnet._core import (
    ARP,
    DHCP,
    GRE,
    ICMP,
    SLL,
    SLL2,
    TCP,
    UDP,
    VLAN,
    VXLAN,
    Ethernet,
    FlowControl,
    ICMPDestinationUnreachable,
    ICMPEchoReply,
    ICMPEchoRequest,
    ICMPTimeExceeded,
    ICMPv6,
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    ICMPv6NeighborAdvert,
    ICMPv6NeighborSolicit,
    ICMPv6Redirect,
    ICMPv6RouterAdvert,
    ICMPv6RouterSolicit,
    IPv4,
    IPv4Option,
    IPv6,
    IPv6Extension,
    IPv6Fragment,
    IPv6Routing,
    MACAddress,
    NDPOption,
    PacketError,
    TCPOption,
    USBPcap,
)

IPv6HopByHop = IPv6Extension
"""Options for every router. Other name of `IPv6Extension`."""

IPv6Destination = IPv6Extension
"""Options for the destination. Other name of `IPv6Extension`."""

__all__ = [
    "ARP",
    "DHCP",
    "GRE",
    "ICMP",
    "SLL",
    "SLL2",
    "TCP",
    "UDP",
    "VLAN",
    "VXLAN",
    "ARPHardwareType",
    "ARPOperation",
    "ClassOfService",
    "DHCPHardwareType",
    "DHCPOperation",
    "EtherType",
    "Ethernet",
    "FlowControl",
    "FlowControlOpcode",
    "ICMPDestinationUnreachable",
    "ICMPDestinationUnreachableCode",
    "ICMPEchoCode",
    "ICMPEchoReply",
    "ICMPEchoRequest",
    "ICMPTimeExceeded",
    "ICMPTimeExceededCode",
    "ICMPType",
    "ICMPv6",
    "ICMPv6EchoCode",
    "ICMPv6EchoReply",
    "ICMPv6EchoRequest",
    "ICMPv6NeighborAdvert",
    "ICMPv6NeighborAdvertFlags",
    "ICMPv6NeighborSolicit",
    "ICMPv6Redirect",
    "ICMPv6RouterAdvert",
    "ICMPv6RouterAdvertFlags",
    "ICMPv6RouterSolicit",
    "ICMPv6Type",
    "IPProtocol",
    "IPv4",
    "IPv4Flags",
    "IPv4Option",
    "IPv4OptionNumber",
    "IPv6",
    "IPv6Destination",
    "IPv6Extension",
    "IPv6Fragment",
    "IPv6HopByHop",
    "IPv6Routing",
    "MACAddress",
    "NDPCode",
    "NDPOption",
    "NDPOptionType",
    "PacketError",
    "TCPFlags",
    "TCPOption",
    "TCPOptionNumber",
    "USBPcap",
]
