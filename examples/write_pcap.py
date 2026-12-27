"""Build two packets and save them as a pcap file.

Usage: python write_pcap.py demo.pcap
"""

import struct
import sys
import time
from pathlib import Path

from pnet.packet import TCP, UDP, Ethernet, EtherType, IPProtocol, IPv4, TCPFlags

SOURCE = "192.0.2.1"


def frame(destination: str, protocol: IPProtocol, segment: TCP | UDP) -> Ethernet:
    """Wrap a TCP segment or UDP datagram in IPv4 and Ethernet."""
    return Ethernet(
        source="02:00:00:00:00:01",
        destination="02:00:00:00:00:02",
        ethertype=EtherType.IPV4,
        payload=IPv4(
            source=SOURCE,
            destination=destination,
            next_level_protocol=protocol,
            payload=segment.with_checksum(SOURCE, destination),
        ),
    )


def dns_query(name: str) -> bytes:
    """Ask for the IPv4 address of a name."""
    header = struct.pack("!6H", 1, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return header + labels + b"\0" + struct.pack("!2H", 1, 1)


def pcap(frames: list[Ethernet]) -> bytes:
    """The pcap file format: a file header, then a header for each packet."""
    seconds = int(time.time())
    data = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for item in frames:
        size = len(item)
        data += struct.pack("<IIII", seconds, 0, size, size) + bytes(item)
    return data


def main() -> None:
    query = UDP(source=50000, destination=53, payload=dns_query("example.com"))
    syn = TCP(source=50001, destination=443, flags=TCPFlags.SYN, window=64240)
    frames = [
        frame("192.0.2.53", IPProtocol.UDP, query),
        frame("198.51.100.7", IPProtocol.TCP, syn),
    ]
    Path(sys.argv[1]).write_bytes(pcap(frames))
    print(f"Wrote {len(frames)} packets to {sys.argv[1]}")


if __name__ == "__main__":
    main()
