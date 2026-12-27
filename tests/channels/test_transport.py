"""Raw transport channels. Those that open one run only where root.py allows it."""

import errno
import os
import signal
import sys
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Address, IPv6Address, ip_address
from types import FrameType
from typing import Any

import pytest

from pnet import transport
from pnet.packet import (
    UDP,
    ICMPEchoReply,
    ICMPEchoRequest,
    ICMPType,
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    ICMPv6Type,
    IPProtocol,
)

privileged = pytest.mark.privileged
both_versions = pytest.mark.parametrize("version", [4, 6])

LOCALHOST = {4: "127.0.0.1", 6: "::1"}
# Reserved for experiments, so nothing else on the computer sends or answers it.
PROTOCOL = IPProtocol.TEST1


@pytest.fixture
def channel() -> Iterator[transport.TransportChannel]:
    with transport.open_channel(PROTOCOL) as channel:
        yield channel


@pytest.mark.skipif(os.geteuid() == 0, reason="root may open channels")
@both_versions
def test_opening_without_the_right_is_a_permission_error(version: int) -> None:
    with pytest.raises(PermissionError) as error:
        transport.open_channel(IPProtocol.ICMP, version=version)
    assert error.value.errno == errno.EPERM


@pytest.mark.parametrize("version", [-1, 0, 5, 260, 2**70])
def test_an_unknown_ip_version_is_a_value_error(version: int) -> None:
    with pytest.raises(ValueError, match="^version must be 4 or 6"):
        transport.open_channel(PROTOCOL, version=version)


@pytest.mark.parametrize("protocol", [-1, 256, 2**70])
def test_an_impossible_protocol_is_a_value_error(protocol: int) -> None:
    with pytest.raises(ValueError, match="^protocol must be between 0 and 255$"):
        transport.open_channel(protocol)


def receive_kind(
    channel: transport.TransportChannel, kind: int
) -> tuple[bytes, IPv4Address | IPv6Address]:
    """Skips other messages, such as our own request, which loopback delivers too."""
    while True:
        data, source = channel.receive(timeout=5)
        if data[0] == kind:
            return data, source


@privileged
def test_pings_localhost_over_ipv4() -> None:
    with transport.open_channel(IPProtocol.ICMP) as channel:
        request = ICMPEchoRequest(identifier=7, sequence_number=1, payload=b"hello")
        channel.send(request, "127.0.0.1")
        data, source = receive_kind(channel, ICMPType.ECHO_REPLY)
    reply = ICMPEchoReply.parse(data)
    assert (reply.identifier, reply.sequence_number) == (7, 1)
    assert reply.payload == b"hello"
    assert source == ip_address("127.0.0.1")


@privileged
def test_pings_localhost_over_ipv6() -> None:
    with transport.open_channel(IPProtocol.ICMPV6, version=6) as channel:
        request = ICMPv6EchoRequest(identifier=7, sequence_number=1, payload=b"hello")
        channel.send(request, "::1")
        data, source = receive_kind(channel, ICMPv6Type.ECHO_REPLY)
    reply = ICMPv6EchoReply.parse(data)
    assert (reply.identifier, reply.sequence_number) == (7, 1)
    assert reply.payload == b"hello"
    assert source == ip_address("::1")


@privileged
@both_versions
def test_delivers_what_was_sent(version: int) -> None:
    address = ip_address(LOCALHOST[version])
    # The most that macOS sends. Its default queue is too small to receive it.
    large = bytes(8192)
    packet = UDP(source=1, destination=2, payload=b"in a packet")
    with transport.open_channel(PROTOCOL, version=version) as channel:
        for sent in (b"hello", bytearray(b"\x45" * 60), large, packet, b""):
            channel.send(sent, address)
            assert channel.receive(timeout=5) == (bytes(sent), address)


@privileged
def test_a_timeout_leaves_the_channel_open(
    channel: transport.TransportChannel,
) -> None:
    start = time.monotonic()
    with pytest.raises(TimeoutError):
        channel.receive(timeout=0.25)
    assert 0.25 <= time.monotonic() - start < 1

    channel.send(b"late", "127.0.0.1", timeout=1)
    assert channel.receive(timeout=5)[0] == b"late"


@privileged
def test_ctrl_c_ends_a_wait_without_a_timeout(
    channel: transport.TransportChannel,
) -> None:
    def interrupt(number: int, frame: FrameType | None) -> None:
        raise KeyboardInterrupt

    previous = signal.signal(signal.SIGALRM, interrupt)
    try:
        signal.setitimer(signal.ITIMER_REAL, 0.05)
        start = time.monotonic()
        with pytest.raises(KeyboardInterrupt):
            channel.receive()
        assert time.monotonic() - start < 1
    finally:
        signal.signal(signal.SIGALRM, previous)


@privileged
def test_closing_ends_the_loop_and_the_wait_of_other_threads(
    channel: transport.TransportChannel,
) -> None:
    with ThreadPoolExecutor() as threads:
        loop = threads.submit(list[Any], channel)
        channel.send(b"hello", "127.0.0.1")
        time.sleep(0.2)
        wait = threads.submit(channel.receive)
        time.sleep(0.2)
        assert not loop.done() and not wait.done()

        channel.close()
        assert loop.result(timeout=1) == [(b"hello", ip_address("127.0.0.1"))]
        with pytest.raises(transport.ChannelClosedError):
            wait.result(timeout=1)


@privileged
def test_a_closed_channel_stays_closed() -> None:
    with transport.open_channel(PROTOCOL) as channel:
        assert not channel.closed
    assert channel.closed
    channel.close()
    with pytest.raises(transport.ChannelClosedError):
        channel.receive()
    with pytest.raises(transport.ChannelClosedError):
        channel.send(b"", "127.0.0.1")
    assert list(channel) == []


def open_files() -> set[int]:
    """The files that stay open, without the one that lists them."""
    found = set()
    for name in os.listdir("/dev/fd"):
        try:
            os.fstat(int(name))
        except OSError:
            continue
        found.add(int(name))
    return found


@privileged
@pytest.mark.parametrize("close", [True, False])
def test_the_socket_stays_in_this_process_and_goes_with_the_channel(
    close: bool,
) -> None:
    before = open_files()
    channel = transport.open_channel(PROTOCOL)
    (socket,) = open_files() - before
    assert not os.get_inheritable(socket)
    if close:
        channel.close()
    else:
        del channel
    assert open_files() == before


@privileged
@pytest.mark.parametrize(
    ("version", "destination", "problem"),
    [
        (4, "::1", "must be an IPv4 address like the channel, got ::1"),
        (6, "127.0.0.1", "must be an IPv6 address like the channel, got 127.0.0.1"),
        (6, "fe80::1%lo", "must not have an IPv6 zone"),
        (6, IPv6Address("fe80::1%lo"), "must not have an IPv6 zone"),
        (4, "localhost", "must be an IP address"),
    ],
)
def test_a_wrong_destination_is_a_value_error(
    version: int, destination: str | IPv6Address, problem: str
) -> None:
    with (
        transport.open_channel(PROTOCOL, version=version) as channel,
        pytest.raises(ValueError, match=f"^destination {problem}"),
    ):
        channel.send(b"hello", destination)


@privileged
@both_versions
def test_a_packet_that_is_too_large_keeps_the_channel_open(version: int) -> None:
    size = 8193 if sys.platform == "darwin" else 65_536
    with transport.open_channel(PROTOCOL, version=version) as channel:
        with pytest.raises(OSError) as error:
            channel.send(bytes(size), LOCALHOST[version])
        assert error.value.errno == errno.EMSGSIZE
        channel.send(b"small", LOCALHOST[version])
        assert channel.receive(timeout=5)[0] == b"small"
