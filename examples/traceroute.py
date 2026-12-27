"""Show the routers on the way to an IPv4 host. Needs root.

Usage: sudo python traceroute.py 1.1.1.1
"""

import sys
import time

from pnet import transport
from pnet.packet import (
    UDP,
    ICMPDestinationUnreachable,
    ICMPTimeExceeded,
    ICMPType,
    IPProtocol,
    IPv4,
)

# Nothing listens there, so the host itself answers with an error too.
FIRST_PORT = 33434
MAX_HOPS = 30


def answer(
    icmp: transport.TransportChannel, port: int, timeout: float
) -> tuple[str, bool]:
    """Return who answered the probe to this port, and whether it was the host."""
    deadline = time.monotonic() + timeout
    while True:
        # The channel also gets the ICMP packets for all other programs.
        data, source = icmp.receive(max(0, deadline - time.monotonic()))
        if data[0] == ICMPType.TIME_EXCEEDED:
            payload = ICMPTimeExceeded.parse(data).payload
        elif data[0] == ICMPType.DESTINATION_UNREACHABLE:
            payload = ICMPDestinationUnreachable.parse(data).payload
        else:
            continue
        # An error contains the start of the packet that caused it.
        header = IPv4.parse(payload)
        if header.next_level_protocol != IPProtocol.UDP:
            continue
        probe = UDP.parse(payload[header.header_length * 4 :])
        if probe.destination == port:
            return str(source), data[0] == ICMPType.DESTINATION_UNREACHABLE


def main() -> None:
    host = sys.argv[1]
    with (
        transport.open_channel(IPProtocol.ICMP) as icmp,
        transport.open_channel(IPProtocol.UDP) as udp,
    ):
        for ttl in range(1, MAX_HOPS + 1):
            port = FIRST_PORT + ttl
            udp.set_ttl(ttl)
            udp.send(UDP(source=50000, destination=port), host)
            try:
                router, arrived = answer(icmp, port, timeout=2)
            except TimeoutError:
                print(f"{ttl:2} no answer")
                continue
            print(f"{ttl:2} {router}")
            if arrived:
                break


if __name__ == "__main__":
    main()
