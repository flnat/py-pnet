"""Compare parsing speed with scapy. Fails when py-pnet is less than 5x faster."""

import sys
from timeit import repeat

from scapy.layers.inet import IP
from scapy.layers.inet import TCP as ScapyTCP
from scapy.layers.l2 import Ether

from py_pnet.packet import TCP, Ethernet, IPv4

FLOOR = 5
FRAME = bytes(
    Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    / IP(src="192.0.2.1", dst="192.0.2.2")
    / ScapyTCP(sport=50000, dport=443, options=[("MSS", 1460)])
    / bytes(512)
)


def with_scapy() -> tuple[object, ...]:
    frame = Ether(FRAME)
    packet, segment = frame[IP], frame[ScapyTCP]
    return frame.type, packet.ttl, packet.src, segment.sport, segment.dport


def with_py_pnet() -> tuple[object, ...]:
    frame = Ethernet.parse(FRAME)
    packet = IPv4.parse(frame.payload)
    segment = TCP.parse(packet.payload)
    source = str(packet.source)
    return frame.ethertype, packet.ttl, source, segment.source, segment.destination


def main() -> int:
    if with_scapy() != with_py_pnet():
        print("The two parsers disagree, so their speed cannot be compared.")
        return 1
    scapy = min(repeat(with_scapy, number=2_000, repeat=7)) / 2_000
    py_pnet = min(repeat(with_py_pnet, number=20_000, repeat=7)) / 20_000
    factor = scapy / py_pnet
    print(f"scapy:   {scapy * 1e6:6.2f} us per frame")
    print(f"py-pnet: {py_pnet * 1e6:6.2f} us per frame")
    print(f"py-pnet is {factor:.1f}x as fast (floor: {FLOOR}x)")
    return 0 if factor >= FLOOR else 1


if __name__ == "__main__":
    sys.exit(main())
