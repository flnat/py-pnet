"""Print one line for each packet in a pcap file.

Usage: python read_pcap.py capture.pcap
"""

import struct
import sys
from collections.abc import Iterator
from pathlib import Path

from pnet.packet import (
    TCP,
    UDP,
    Ethernet,
    EtherType,
    IPProtocol,
    IPv4,
    IPv6,
    PacketError,
    TCPFlags,
)

BYTE_ORDERS = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}
ETHERNET = 1


def frames(data: bytes) -> Iterator[bytes]:
    """Yield each captured frame."""
    order = BYTE_ORDERS.get(data[:4])
    if order is None:
        sys.exit("Not a pcap file. Convert pcapng with: editcap -F pcap in out")
    if struct.unpack_from(order + "I", data, 20)[0] != ETHERNET:
        sys.exit("This script reads only captures from Ethernet or Wi-Fi interfaces")
    position = 24
    while position < len(data):
        size = struct.unpack_from(order + "I", data, position + 8)[0]
        position += 16
        yield data[position : position + size]
        position += size


def describe(data: bytes) -> str:
    """Say who sent a frame to whom, and what is in it."""
    frame = Ethernet.parse(data)
    ip: IPv4 | IPv6
    if frame.ethertype == EtherType.IPV4:
        ip = IPv4.parse(frame.payload)
        protocol = ip.next_level_protocol
        if ip.fragment_offset:
            return f"{ip.source} > {ip.destination} later fragment"
    elif frame.ethertype == EtherType.IPV6:
        ip = IPv6.parse(frame.payload)
        protocol = ip.next_header
    else:
        return f"{frame.source} > {frame.destination} EtherType {frame.ethertype:#06x}"

    if protocol == IPProtocol.TCP:
        tcp = TCP.parse(ip.payload)
        flags = " ".join(flag.name or "" for flag in TCPFlags(tcp.flags))
        return (
            f"{ip.source}:{tcp.source} > {ip.destination}:{tcp.destination} TCP {flags}"
        )
    if protocol == IPProtocol.UDP:
        udp = UDP.parse(ip.payload)
        return (
            f"{ip.source}:{udp.source} > {ip.destination}:{udp.destination} "
            f"UDP {len(udp.payload)} bytes"
        )
    return f"{ip.source} > {ip.destination} protocol {protocol}"


def main() -> None:
    for data in frames(Path(sys.argv[1]).read_bytes()):
        try:
            print(describe(data))
        except PacketError as error:
            print(f"Malformed packet: {error}")


if __name__ == "__main__":
    main()
