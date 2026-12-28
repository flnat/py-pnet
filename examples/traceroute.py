"""Show the routers on the way to an IPv4 host. Needs root.

Usage: sudo python traceroute.py 1.1.1.1
"""

import sys
import time

from pnet import transport
from pnet.packet import (
    UDP,
    ICMPDestinationUnreachable,
    ICMPDestinationUnreachableCode,
    ICMPTimeExceeded,
    ICMPType,
    IPProtocol,
    IPv4,
    PacketError,
)

# Nothing listens there, so the host itself answers with an error too.
FIRST_PORT = 33434
FROM_THE_HOST = ICMPDestinationUnreachableCode.DESTINATION_PORT_UNREACHABLE
MAX_HOPS = 30


def read_error(data: bytes) -> tuple[int, int | None] | None:
    """Read an ICMP error about a UDP packet, or return None for another message.

    Return the port that the UDP packet was for, and the code that says why it is
    unreachable. The code is None if only the TTL ran out.
    """
    error: ICMPTimeExceeded | ICMPDestinationUnreachable
    if data[:1] == bytes([ICMPType.TIME_EXCEEDED]):
        error, code = ICMPTimeExceeded.parse(data), None
    elif data[:1] == bytes([ICMPType.DESTINATION_UNREACHABLE]):
        error = ICMPDestinationUnreachable.parse(data)
        code = error.icmp_code
    else:
        return None
    # An error contains the start of the packet that caused it.
    header = IPv4.parse(error.payload)
    if header.next_level_protocol != IPProtocol.UDP:
        return None
    probe = UDP.parse(error.payload[header.header_length * 4 :])
    return probe.destination, code


def answer(
    icmp: transport.TransportChannel, port: int, timeout: float
) -> tuple[str, int | None]:
    """Return who answered the probe to this port, and why it is unreachable."""
    deadline = time.monotonic() + timeout
    while (left := deadline - time.monotonic()) > 0:
        # The channel also gets the ICMP packets for all other programs.
        data, source = icmp.receive(left)
        try:
            error = read_error(data)
        except PacketError:
            continue
        if error and error[0] == port:
            return str(source), error[1]
    raise TimeoutError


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
                router, code = answer(icmp, port, timeout=2)
            except TimeoutError:
                print(f"{ttl:2} no answer")
                continue
            if code in (None, FROM_THE_HOST):
                print(f"{ttl:2} {router}")
            else:
                # Often a router on the way, which can't pass the packets on.
                print(f"{ttl:2} {router} unreachable, code {code}")
            if code is not None:
                break


if __name__ == "__main__":
    main()
