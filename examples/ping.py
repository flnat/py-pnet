"""Ping an IPv4 host three times.

Usage: python ping.py 1.1.1.1
"""

import socket
import sys
import time

from pnet.packet import ICMPEchoReply, ICMPEchoRequest, ICMPType, IPv4


def ping(host: str, sequence_number: int) -> float:
    """Send one echo request and return the seconds until its reply."""
    request = ICMPEchoRequest(sequence_number=sequence_number, payload=b"py-pnet")
    with socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP
    ) as channel:
        channel.settimeout(2)
        start = time.perf_counter()
        channel.sendto(bytes(request), (host, 0))
        while True:
            data = channel.recv(65535)
            if sys.platform == "darwin":
                # macOS includes the IP header, with its length field changed.
                data = data[IPv4.parse(data).header_length * 4 :]
            reply = ICMPEchoReply.parse(data)
            if (
                reply.icmp_type == ICMPType.ECHO_REPLY
                and reply.sequence_number == sequence_number
            ):
                return time.perf_counter() - start


def main() -> None:
    host = sys.argv[1]
    for sequence_number in range(1, 4):
        try:
            seconds = ping(host, sequence_number)
        except TimeoutError:
            print(f"{host} did not answer {sequence_number}")
        else:
            print(f"{host} answered {sequence_number} in {seconds * 1000:.1f} ms")


if __name__ == "__main__":
    main()
