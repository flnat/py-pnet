"""Print one line for each packet in a capture file.

Usage: python read_pcap.py capture.pcap
"""

import sys

from pnet.packet import (
    SLL,
    SLL2,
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
from pnet.pcap import CapturedPacket, LinkType, PcapReader


def unwrap(packet: CapturedPacket) -> tuple[int, bytes]:
    """Return the EtherType of what follows the link header, and its bytes."""
    match packet.link_type:
        case LinkType.ETHERNET:
            frame = Ethernet.parse(packet)
            return frame.ethertype, frame.payload
        case LinkType.LINUX_SLL:
            cooked = SLL.parse(packet)
            return cooked.protocol, cooked.payload
        case LinkType.LINUX_SLL2:
            cooked2 = SLL2.parse(packet)
            return cooked2.protocol_type, cooked2.payload
        case LinkType.RAW | LinkType.IPV4 | LinkType.IPV6:
            version = int.from_bytes(packet[:1]) >> 4
            return EtherType.IPV6 if version == 6 else EtherType.IPV4, packet
        case other:
            sys.exit(f"This script cannot read link type {other}")


def describe(packet: CapturedPacket) -> str:
    """Say who sent a packet to whom, and what is in it."""
    ethertype, data = unwrap(packet)
    ip: IPv4 | IPv6
    if ethertype == EtherType.IPV4:
        ip = IPv4.parse(data)
        protocol = ip.next_level_protocol
        if ip.fragment_offset:
            return f"{ip.source} > {ip.destination} later fragment"
    elif ethertype == EtherType.IPV6:
        ip = IPv6.parse(data)
        protocol = ip.next_header
    else:
        return f"EtherType {ethertype:#06x}, {len(data)} bytes"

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
    with PcapReader(sys.argv[1]) as reader:
        for packet in reader:
            try:
                print(describe(packet))
            except PacketError as error:
                print(f"Malformed packet: {error}")


if __name__ == "__main__":
    try:
        main()
    except (EOFError, PacketError) as error:
        sys.exit(f"{sys.argv[1]}: {error}")
