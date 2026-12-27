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
    EtherType,
    ICMPDestinationUnreachableCode,
    ICMPEchoCode,
    ICMPTimeExceededCode,
    ICMPType,
    ICMPv6Type,
    IPProtocol,
    IPv4Flags,
    IPv4OptionNumber,
    TCPFlags,
    TCPOptionNumber,
)
from pnet._core import (
    ARP,
    ICMP,
    TCP,
    UDP,
    VLAN,
    Ethernet,
    ICMPDestinationUnreachable,
    ICMPEchoReply,
    ICMPEchoRequest,
    ICMPTimeExceeded,
    ICMPv6,
    IPv4,
    IPv4Option,
    IPv6,
    MACAddress,
    PacketError,
    TCPOption,
)

__all__ = [
    "ARP",
    "ARPHardwareType",
    "ARPOperation",
    "ClassOfService",
    "EtherType",
    "Ethernet",
    "ICMP",
    "ICMPDestinationUnreachable",
    "ICMPDestinationUnreachableCode",
    "ICMPEchoCode",
    "ICMPEchoReply",
    "ICMPEchoRequest",
    "ICMPTimeExceeded",
    "ICMPTimeExceededCode",
    "ICMPType",
    "ICMPv6",
    "ICMPv6Type",
    "IPProtocol",
    "IPv4",
    "IPv4Flags",
    "IPv4Option",
    "IPv4OptionNumber",
    "IPv6",
    "MACAddress",
    "PacketError",
    "TCP",
    "TCPFlags",
    "TCPOption",
    "TCPOptionNumber",
    "UDP",
    "VLAN",
]
