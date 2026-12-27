"""Parse network packets, one layer at a time.

>>> frame = Ethernet.parse(data)
>>> packet = IPv4.parse(frame.payload)
>>> segment = TCP.parse(packet.payload)
>>> segment.destination
443
"""

from py_pnet._constants import (
    EtherType,
    IPProtocol,
    IPv4Flags,
    IPv4OptionNumber,
    TCPFlags,
    TCPOptionNumber,
)
from py_pnet._core import (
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
