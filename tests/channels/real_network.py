"""Not for `main`: asks the router and the DNS server of this computer, once each way.

The log is public, so nothing here prints an address, a name or a packet.
"""

import json
import platform
import re
import socket
import subprocess
import sys
import time
from collections.abc import Callable
from importlib.metadata import version
from pathlib import Path

import pnet._core
from pnet import datalink, transport
from pnet.packet import (
    ARP,
    DNS,
    UDP,
    ARPOperation,
    DNSQuery,
    DNSType,
    Ethernet,
    EtherType,
    IPProtocol,
    IPv4,
    MACAddress,
)

LINUX = sys.platform == "linux"
BROADCAST = "ff:ff:ff:ff:ff:ff"
# The computer talks to this host anyway, so its DNS server knows the name.
QUESTION = DNSQuery(qname="github.com", qtype=DNSType.A)
TRIES, WAIT = 3, 3.0


def output(*command: str) -> str:
    text: str = subprocess.run(
        command, check=True, capture_output=True, text=True
    ).stdout
    return text


def dns_server() -> str:
    """The server that the system asks, not its own cache on 127.0.0.53."""
    path = Path("/run/systemd/resolve/resolv.conf" if LINUX else "/etc/resolv.conf")
    found: list[str] = re.findall(
        r"^nameserver\s+([\d.]+)$", path.read_text(), re.MULTILINE
    )
    return next(address for address in found if not address.startswith("127."))


def route(destination: str) -> tuple[str, str]:
    """The interface and the next stop on the way to an address."""
    if LINUX:
        (way,) = json.loads(output("ip", "-json", "route", "get", destination))
        return str(way["dev"]), str(way.get("gateway", destination))
    text = output("route", "-n", "get", destination)
    (interface,) = re.findall(r"interface: (\S+)", text)
    gateway = re.findall(r"gateway: ([\d.]+)$", text, re.MULTILINE)
    return interface, gateway[0] if gateway else destination


def exchange[T](
    send: Callable[[], None], receive: Callable[[float], T | None]
) -> tuple[T, float, int]:
    """The answer, how long it took, and how often we asked."""
    for attempt in range(1, TRIES + 1):
        start = time.monotonic()
        send()
        while (left := start + WAIT - time.monotonic()) > 0:
            try:
                answer = receive(left)
            except TimeoutError:
                break
            if answer is not None:
                return answer, time.monotonic() - start, attempt
    raise SystemExit(f"no answer after {TRIES} questions")


def report(what: str, seconds: float, attempts: int, more: str = "") -> None:
    milliseconds = seconds * 1000
    print(f"{what}: answered after {milliseconds:.1f} ms, asked {attempts}x{more}")


def ask_router(
    channel: datalink.DatalinkChannel, ours: tuple[MACAddress, str], router: str
) -> MACAddress:
    question = Ethernet(
        source=ours[0],
        destination=BROADCAST,
        ethertype=EtherType.ARP,
        payload=ARP(
            operation=ARPOperation.REQUEST,
            sender_hw_addr=ours[0],
            sender_proto_addr=ours[1],
            target_hw_addr="00:00:00:00:00:00",
            target_proto_addr=router,
        ),
    )

    def receive(left: float) -> MACAddress | None:
        frame = Ethernet.parse(channel.receive(left))
        if frame.ethertype != EtherType.ARP:
            return None
        answer = ARP.parse(frame.payload)
        if (
            answer.operation != ARPOperation.REPLY
            or str(answer.sender_proto_addr) != router
        ):
            return None
        return answer.sender_hw_addr

    found, seconds, attempts = exchange(lambda: channel.send(question), receive)
    report("ARP through pnet.datalink", seconds, attempts)
    return found


def answers(data: bytes, port: int, identifier: int) -> int | None:
    """How many records answer our question, if this UDP packet does."""
    if len(data) < 20:
        return None
    udp = UDP.parse(data)
    if (udp.source, udp.destination) != (53, port):
        return None
    message = DNS.parse(udp.payload)
    if message.id != identifier or not message.is_response:
        return None
    return len(message.responses)


def main() -> None:
    library = Path(pnet._core.__file__).resolve()
    print(
        f"py-pnet {version('py-pnet')} on {sys.platform} {platform.machine()}", end=", "
    )
    print(f"Python {platform.python_version()}")
    if not library.is_relative_to(Path(sys.prefix).resolve()):
        raise SystemExit("this is not the package from PyPI")

    server = dns_server()
    name, router = route(server)
    (interface,) = [i for i in datalink.interfaces() if i.name == name]
    if interface.is_loopback:
        raise SystemExit("this is not a real network")
    own = str(next(i.ip for i in interface.ips if i.version == 4))
    # A recent macOS hides the hardware address from programs.
    mac = interface.mac or MACAddress(
        re.findall(r"ether (\S+)", output("ifconfig", name))[0]
    )

    with (
        # We need only frames for this computer. The option exists only on Linux.
        datalink.open_channel(
            interface, promiscuous=False if LINUX else None
        ) as frames,
        # Keeps the ports for us. Otherwise the system would answer the DNS server
        # that nobody uses them.
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as first,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as second,
    ):
        ports = []
        for reserved in (first, second):
            reserved.bind((own, 0))
            ports.append(reserved.getsockname()[1])
        next_stop = ask_router(frames, (mac, own), router)

        def question(number: int) -> UDP:
            message = DNS(id=number, is_recursion_desirable=True, queries=[QUESTION])
            udp = UDP(source=ports[number - 1], destination=53, payload=message)
            return udp.with_checksum(own, server)

        def from_frames(number: int) -> Callable[[float], int | None]:
            def receive(left: float) -> int | None:
                frame = Ethernet.parse(frames.receive(left))
                if frame.ethertype != EtherType.IPV4:
                    return None
                packet = IPv4.parse(frame.payload)
                if (
                    packet.next_level_protocol != IPProtocol.UDP
                    or str(packet.source) != server
                ):
                    return None
                return answers(packet.payload, ports[number - 1], number)

            return receive

        whole = Ethernet(
            source=mac,
            destination=next_stop,
            ethertype=EtherType.IPV4,
            payload=IPv4(
                source=own,
                destination=server,
                next_level_protocol=IPProtocol.UDP,
                payload=question(1),
            ),
        )
        records, seconds, attempts = exchange(
            lambda: frames.send(whole), from_frames(1)
        )
        report("DNS through pnet.datalink", seconds, attempts, f", {records} records")

        with transport.open_channel(IPProtocol.UDP) as packets:

            def from_packets(left: float) -> int | None:
                data, source = packets.receive(left)
                return answers(data, ports[1], 2) if str(source) == server else None

            # macOS never delivers UDP to a raw channel, so the frames show the answer.
            receive = from_packets if LINUX else from_frames(2)
            records, seconds, attempts = exchange(
                lambda: packets.send(question(2), server), receive
            )
        where = "" if LINUX else " (answer through pnet.datalink)"
        report(
            f"DNS through pnet.transport{where}",
            seconds,
            attempts,
            f", {records} records",
        )


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Its text could hold an address.
        trace = error.__traceback__
        while trace and trace.tb_next:
            trace = trace.tb_next
        line = trace.tb_lineno if trace else 0
        number = getattr(error, "errno", None)
        sys.exit(f"{type(error).__name__}, errno {number}, line {line}")
