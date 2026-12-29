"""Compare the speed with scapy.

Fails when py-pnet parses less than 5x, or reads capture files less than 1.5x as fast.
"""

import struct
import sys
from collections.abc import Callable
from functools import partial
from tempfile import NamedTemporaryFile
from timeit import repeat

from scapy.layers.inet import IP
from scapy.layers.inet import TCP as ScapyTCP
from scapy.layers.l2 import Ether
from scapy.utils import RawPcapReader

from pnet.packet import TCP, Ethernet, IPv4
from pnet.pcap import PcapReader

PARSE_FLOOR = 5
READ_FLOOR = 1.5
FRAME = bytes(
    Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    / IP(src="192.0.2.1", dst="192.0.2.2")
    / ScapyTCP(sport=50000, dport=443, options=[("MSS", 1460)])
    / bytes(512)
)
PACKETS = 20_000
CAPTURE = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + PACKETS * (
    struct.pack("<4I", 1_700_000_000, 123_456, len(FRAME), len(FRAME)) + FRAME
)


def parse_with_scapy() -> tuple[object, ...]:
    frame = Ether(FRAME)
    packet, segment = frame[IP], frame[ScapyTCP]
    return frame.type, packet.ttl, packet.src, segment.sport, segment.dport


def parse_with_py_pnet() -> tuple[object, ...]:
    frame = Ethernet.parse(FRAME)
    packet = IPv4.parse(frame.payload)
    segment = TCP.parse(packet.payload)
    source = str(packet.source)
    return frame.ethertype, packet.ttl, source, segment.source, segment.destination


def read_with_scapy(path: str) -> int:
    with RawPcapReader(path) as reader:
        return sum(len(data) for data, _ in reader)


def read_with_py_pnet(path: str) -> int:
    with PcapReader(path) as reader:
        return sum(len(packet) for packet in reader)


def is_faster(
    title: str,
    floor: float,
    scapy: tuple[Callable[[], object], int],
    py_pnet: tuple[Callable[[], object], int],
    packets: int = 1,
) -> bool:
    """Time two functions that do the same, each with the number of its calls."""
    if scapy[0]() != py_pnet[0]():
        print(f"{title}: the results differ, so the speed cannot be compared.")
        return False
    times = []
    for name, (function, calls) in (("scapy", scapy), ("py-pnet", py_pnet)):
        best = min(repeat(function, number=calls, repeat=7)) / calls / packets
        print(f"{title} with {name + ':':8} {best * 1e6:6.2f} us per packet")
        times.append(best)
    factor = times[0] / times[1]
    print(f"{title}: py-pnet is {factor:.1f}x as fast (floor: {floor}x)")
    return factor >= floor


def main() -> int:
    parses = is_faster(
        "Parsing",
        PARSE_FLOOR,
        (parse_with_scapy, 2_000),
        (parse_with_py_pnet, 20_000),
    )
    with NamedTemporaryFile(suffix=".pcap") as file:
        file.write(CAPTURE)
        file.flush()
        reads = is_faster(
            "Reading",
            READ_FLOOR,
            (partial(read_with_scapy, file.name), 1),
            (partial(read_with_py_pnet, file.name), 1),
            PACKETS,
        )
    return 0 if parses and reads else 1


if __name__ == "__main__":
    sys.exit(main())
