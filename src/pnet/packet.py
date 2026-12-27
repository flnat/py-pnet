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
    EtherType,
    IPProtocol,
    IPv4Flags,
    IPv4OptionNumber,
    TCPFlags,
    TCPOptionNumber,
)
from pnet._core import (
    TCP,
    Ethernet,
    IPv4,
    IPv4Option,
    MACAddress,
    PacketError,
    TCPOption,
)

__all__ = [
    "TCP",
    "EtherType",
    "Ethernet",
    "IPProtocol",
    "IPv4",
    "IPv4Flags",
    "IPv4Option",
    "IPv4OptionNumber",
    "MACAddress",
    "PacketError",
    "TCPFlags",
    "TCPOption",
    "TCPOptionNumber",
]
