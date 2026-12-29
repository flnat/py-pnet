"""Raw transport channels. Those that open one run only where root.py allows it."""

import errno
import os
import select
import selectors
import signal
import socket
import subprocess
import sys
import time
import tomllib
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import Path
from queue import SimpleQueue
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
    IPv4,
    IPv4Flags,
    IPv4Option,
    IPv4OptionNumber,
    PacketError,
)

privileged = pytest.mark.privileged
both_versions = pytest.mark.parametrize("version", [4, 6])

LOCALHOST = {4: "127.0.0.1", 6: "::1"}
# Reserved for experiments, so nothing else on the computer sends or answers it.
PROTOCOL = IPProtocol.TEST1
# Longer than any wait here should take. CI machines can stall, so that less would
# fail now and then.
TOO_LONG = 5


@pytest.fixture
def channel() -> Iterator[transport.TransportChannel]:
    with transport.open_channel(PROTOCOL) as channel:
        yield channel


def missing_right() -> str:
    """What an error says to a program that may not open channels."""
    root = Path(__file__).parents[2]
    site = tomllib.loads((root / "zensical.toml").read_text())["project"]["site_url"]
    assert "\n## Root and permissions\n" in (root / "docs/channels.md").read_text()
    right = "root"
    if sys.platform == "linux":
        right = "the capability CAP_NET_RAW, which root usually has"
    return f"a channel needs {right}. See {site}channels/#root-and-permissions"


@pytest.mark.skipif(os.geteuid() == 0, reason="root may open channels")
@both_versions
def test_opening_without_the_right_is_a_permission_error(version: int) -> None:
    with pytest.raises(PermissionError) as error:
        transport.open_channel(PROTOCOL, version=version)
    assert error.value.errno == errno.EPERM
    assert error.value.strerror == f"{os.strerror(errno.EPERM)}: {missing_right()}"


@pytest.mark.parametrize("version", [-1, 0, 5, 260, 2**70])
def test_an_unknown_ip_version_is_a_value_error(version: int) -> None:
    with pytest.raises(ValueError, match="^version must be 4 or 6"):
        transport.open_channel(PROTOCOL, version=version)


@pytest.mark.parametrize("protocol", [-1, 256, 2**70])
def test_an_impossible_protocol_is_a_value_error(protocol: int) -> None:
    with pytest.raises(ValueError, match="^protocol must be between 0 and 255$"):
        transport.open_channel(protocol)


@pytest.mark.parametrize("ttl", [-1, 0, 256, 2**70])
def test_an_impossible_ttl_is_a_value_error(ttl: int) -> None:
    with pytest.raises(ValueError, match="^ttl must be between 1 and 255$"):
        transport.open_channel(PROTOCOL, ttl=ttl)


@pytest.mark.parametrize("ecn", [-1, 4, 2**70])
def test_an_impossible_ecn_is_a_value_error(ecn: int) -> None:
    with pytest.raises(ValueError, match="^ecn must be between 0 and 3$"):
        transport.open_channel(PROTOCOL, ecn=ecn)


@pytest.mark.parametrize(
    ("protocol", "version", "advice"),
    [
        (IPProtocol.ICMP, 6, "pass version=4, or IPProtocol.ICMPV6 for IPv6"),
        (IPProtocol.ICMPV6, 4, "pass version=6, or IPProtocol.ICMP for IPv4"),
        (58, 4, "pass version=6"),
    ],
)
@pytest.mark.parametrize("whole_packets", [False, True])
def test_icmp_of_the_other_ip_version_is_a_value_error(
    protocol: int, version: int, advice: str, whole_packets: bool
) -> None:
    with pytest.raises(ValueError, match=advice):
        transport.open_channel(protocol, version=version, whole_packets=whole_packets)


def test_ipv6_has_no_whole_packets() -> None:
    with pytest.raises(ValueError, match="^whole_packets needs IP version 4"):
        transport.open_channel(PROTOCOL, version=6, whole_packets=True)


@pytest.mark.parametrize("option", ["ttl", "ecn"])
def test_whole_packets_have_their_own_ttl_and_ecn(option: str) -> None:
    values = {option: 1}
    with pytest.raises(ValueError, match=f"^{option} has no effect with whole_packets"):
        transport.open_channel(PROTOCOL, whole_packets=True, **values)


def receive_kind(
    channel: transport.TransportChannel, kind: int
) -> tuple[bytes, IPv4Address | IPv6Address]:
    """Skips other messages, such as our own request, which loopback delivers too."""
    while True:
        data, source = channel.receive(timeout=TOO_LONG)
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
            assert channel.receive(timeout=TOO_LONG) == (bytes(sent), address)


def ends_on_time(wait: Callable[[], None], least: float) -> bool:
    """Whether `wait` ends less than 0.5 seconds late in one of three runs.

    CI machines can stall, but hardly three times in a row. No run may be early.
    """
    for _ in range(3):
        start = time.monotonic()
        wait()
        elapsed = time.monotonic() - start
        assert elapsed >= least
        if elapsed < least + 0.5:
            return True
    return False


@privileged
def test_a_timeout_leaves_the_channel_open(
    channel: transport.TransportChannel,
) -> None:
    def wait() -> None:
        with pytest.raises(TimeoutError):
            channel.receive(timeout=0.25)

    assert ends_on_time(wait, 0.25)

    channel.send(b"late", "127.0.0.1", timeout=TOO_LONG)
    assert channel.receive(timeout=TOO_LONG)[0] == b"late"


@privileged
def test_ctrl_c_ends_a_wait_without_a_timeout(
    channel: transport.TransportChannel,
) -> None:
    def interrupt(number: int, frame: FrameType | None) -> None:
        raise KeyboardInterrupt

    def wait() -> None:
        with pytest.raises(KeyboardInterrupt):
            signal.setitimer(signal.ITIMER_REAL, 0.05)
            channel.receive()

    previous = signal.signal(signal.SIGALRM, interrupt)
    try:
        assert ends_on_time(wait, 0)
    finally:
        signal.signal(signal.SIGALRM, previous)


@privileged
def test_closing_ends_the_loop_and_the_wait_of_other_threads(
    channel: transport.TransportChannel,
) -> None:
    received = SimpleQueue[Any]()

    def receive_all() -> None:
        for packet in channel:
            received.put(packet)

    # Closes the channel first, so that a failure doesn't leave the threads waiting.
    with ThreadPoolExecutor() as threads, channel:
        loop = threads.submit(receive_all)
        channel.send(b"hello", "127.0.0.1")
        hello = received.get(timeout=TOO_LONG)
        assert hello == (b"hello", ip_address("127.0.0.1"))
        wait = threads.submit(channel.receive)
        time.sleep(0.2)
        assert not loop.done() and not wait.done()

        channel.close()
        loop.result(timeout=TOO_LONG)
        with pytest.raises(transport.ChannelClosedError):
            wait.result(timeout=TOO_LONG)
        assert received.empty()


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
    (file,) = open_files() - before
    assert not os.get_inheritable(file)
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
        assert channel.receive(timeout=TOO_LONG)[0] == b"small"


def test_the_ecn_values_are_those_of_the_ip_header() -> None:
    # RFC 3168, section 5. ECT(0) is the larger one of the two.
    values = {ecn.name: ecn.value for ecn in transport.ECN}
    assert values == {"NOT_ECT": 0b00, "ECT1": 0b01, "ECT0": 0b10, "CE": 0b11}


class Observer:
    """Reads the TTL and the ECN value of the packets that arrive."""

    def __init__(self, version: int) -> None:
        family = socket.AF_INET if version == 4 else socket.AF_INET6
        self.socket = socket.socket(family, socket.SOCK_RAW, PROTOCOL)
        self.socket.settimeout(TOO_LONG)
        if version == 6:
            for option in (socket.IPV6_RECVHOPLIMIT, socket.IPV6_RECVTCLASS):
                self.socket.setsockopt(socket.IPPROTO_IPV6, option, 1)

    def next(self) -> tuple[int, int]:
        data, details, _, _ = self.socket.recvmsg(100, 100)
        if self.socket.family == socket.AF_INET:
            return data[8], data[1] & 3
        values = {
            kind: int.from_bytes(value[:4], sys.byteorder) for _, kind, value in details
        }
        return values[socket.IPV6_HOPLIMIT], values[socket.IPV6_TCLASS] & 3


@pytest.fixture
def observer(request: pytest.FixtureRequest) -> Iterator[Observer]:
    observer = Observer(request.getfixturevalue("version"))
    with observer.socket:
        yield observer


@privileged
@both_versions
def test_packets_carry_the_ttl_and_ecn_that_was_set_last(
    version: int, observer: Observer
) -> None:
    ecn = transport.ECN
    with transport.open_channel(
        PROTOCOL, version=version, ttl=9, ecn=ecn.ECT0
    ) as channel:

        def sent() -> tuple[int, int]:
            channel.send(b"hello", LOCALHOST[version])
            return observer.next()

        assert sent() == (9, ecn.ECT0)
        for ttl, value in [(255, ecn.CE), (1, ecn.ECT1), (64, ecn.NOT_ECT)]:
            channel.set_ttl(ttl)
            channel.set_ecn(value)
            assert sent() == (ttl, value)

        with pytest.raises(ValueError, match="^ttl must be between 1 and 255$"):
            channel.set_ttl(0)
        with pytest.raises(ValueError, match="^ecn must be between 0 and 3$"):
            channel.set_ecn(4)
        assert sent() == (64, ecn.NOT_ECT)


@privileged
@pytest.mark.skipif(sys.platform != "linux", reason="needs a network of its own")
@pytest.mark.parametrize("version", [4])
def test_the_ttl_also_applies_to_multicast(version: int, observer: Observer) -> None:
    route = ["239.0.0.0/8", "dev", "lo"]
    subprocess.run(["ip", "route", "add", *route], check=True)
    try:
        group = socket.inet_aton("239.1.1.1") + socket.inet_aton("127.0.0.1")
        observer.socket.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group)
        with transport.open_channel(PROTOCOL, ttl=9) as channel:
            channel.send(b"hello", "239.1.1.1")
            assert observer.next() == (9, transport.ECN.NOT_ECT)
    finally:
        subprocess.run(["ip", "route", "del", *route], check=True)


def whole_packet(length: int, **fields: Any) -> IPv4:
    """An IPv4 packet of this length, header included."""
    packet = IPv4(
        source="127.0.0.1",
        destination="127.0.0.1",
        next_level_protocol=PROTOCOL,
        identification=0x1234,
        flags=IPv4Flags.DONT_FRAGMENT,
        ttl=9,
        ecn=transport.ECN.ECT0,
        payload=bytes(length - 20),
    )
    return packet.replace(checksum=None, **fields)


# 257 and 514 have the same bytes in both byte orders.
@privileged
@pytest.mark.parametrize("length", [20, 46, 257, 277, 514, 534, 8192])
def test_a_whole_packet_arrives_as_it_was_sent(length: int) -> None:
    sent = whole_packet(length)
    with transport.open_channel(PROTOCOL, whole_packets=True) as channel:
        channel.send(sent, "127.0.0.1")
        data, source = channel.receive(timeout=5)
    received = IPv4.parse(data)
    assert received.replace(checksum=None) == sent
    assert source == ip_address("127.0.0.1")


@privileged
@both_versions
@pytest.mark.parametrize("length", [8176, 8192, 65_515])
def test_large_packets_arrive(version: int, length: int) -> None:
    """65515 bytes and the header are the most that IPv4 allows."""
    family = socket.AF_INET if version == 4 else socket.AF_INET6
    with (
        transport.open_channel(PROTOCOL, version=version) as channel,
        socket.socket(family, socket.SOCK_RAW, PROTOCOL) as sender,
    ):
        # macOS would not send more than 8192 bytes otherwise.
        sender.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 131_072)
        sender.sendto(bytes(length), (LOCALHOST[version], 0))
        assert channel.receive(timeout=5)[0] == bytes(length)


@privileged
@pytest.mark.skipif(sys.platform != "linux", reason="needs a network of its own")
def test_linux_splits_no_whole_packet(channel: transport.TransportChannel) -> None:
    def set_mtu(size: int) -> None:
        command = ["ip", "link", "set", "lo", "mtu", str(size)]
        subprocess.run(command, check=True)

    set_mtu(1500)
    try:
        with transport.open_channel(PROTOCOL, whole_packets=True) as whole:
            with pytest.raises(OSError) as error:
                whole.send(whole_packet(1501, flags=0), "127.0.0.1")
            assert error.value.errno == errno.EMSGSIZE
            whole.send(whole_packet(1500), "127.0.0.1")
            assert channel.receive(timeout=5)[0] == bytes(1480)
        # Without its own header, a larger packet arrives in one piece again.
        channel.send(bytes(1481), "127.0.0.1")
        assert channel.receive(timeout=5)[0] == bytes(1481)
    finally:
        set_mtu(65_536)


@privileged
def test_a_whole_packet_keeps_its_options() -> None:
    option = IPv4Option(number=IPv4OptionNumber.NOP)
    sent = whole_packet(46, options=[option] * 4, header_length=None, total_length=None)
    with transport.open_channel(PROTOCOL, whole_packets=True) as channel:
        channel.send(sent, "127.0.0.1")
        received = IPv4.parse(channel.receive(timeout=5)[0])
    assert received.replace(checksum=None) == sent


@privileged
def test_a_whole_packet_without_a_whole_header_is_refused() -> None:
    with transport.open_channel(PROTOCOL, whole_packets=True) as channel:
        with pytest.raises(PacketError, match="needs at least 20 bytes, got 19"):
            channel.send(bytes(19), "127.0.0.1")
        for set_option in (channel.set_ttl, channel.set_ecn):
            with pytest.raises(ValueError, match="has no effect with whole_packets"):
                set_option(1)


@privileged
def test_linux_corrects_a_total_length_that_macos_refuses() -> None:
    wrong = whole_packet(46, total_length=60)
    with transport.open_channel(PROTOCOL, whole_packets=True) as channel:
        if sys.platform == "darwin":
            with pytest.raises(OSError) as error:
                channel.send(wrong, "127.0.0.1")
            assert error.value.errno == errno.EINVAL
            channel.send(whole_packet(46), "127.0.0.1")
        else:
            channel.send(wrong, "127.0.0.1")
        data, _ = channel.receive(timeout=5)
    assert (len(data), IPv4.parse(data).total_length) == (46, 46)


@privileged
def test_the_system_replaces_the_checksum_and_an_identification_of_0() -> None:
    right = whole_packet(46)
    wrong = right.replace(checksum=right.checksum ^ 0xFFFF)
    # macOS may leave the checksum out on loopback, where nothing can get lost.
    expected = [right.checksum, 0] if sys.platform == "darwin" else [right.checksum]
    unnumbered = whole_packet(46, identification=0, flags=0)
    with transport.open_channel(PROTOCOL, whole_packets=True) as channel:
        channel.send(wrong, "127.0.0.1")
        received = IPv4.parse(channel.receive(timeout=5)[0])
        assert received.checksum in expected
        assert received.replace(checksum=None) == right

        numbers = set()
        for _ in range(3):
            channel.send(unnumbered, "127.0.0.1")
            received = IPv4.parse(channel.receive(timeout=5)[0])
            numbers.add(received.identification)
            assert received.replace(identification=0, checksum=None) == unnumbered
    # The system may choose 0 too, but hardly three times in a row.
    assert numbers != {0}


@privileged
def test_linux_takes_the_route_to_the_destination_and_macos_to_the_header() -> None:
    # An address for documentation (RFC 5737), which no computer has.
    elsewhere = "192.0.2.1"
    sent = whole_packet(46)
    with transport.open_channel(PROTOCOL, whole_packets=True) as channel:
        if sys.platform == "darwin":
            channel.send(sent, elsewhere)
        else:
            # The network of this test knows no way out.
            with pytest.raises(OSError) as error:
                channel.send(sent, elsewhere)
            assert error.value.errno == errno.ENETUNREACH
            sent = whole_packet(46, destination=elsewhere)
            channel.send(sent, "127.0.0.1")
        received = IPv4.parse(channel.receive(timeout=5)[0])
    assert received.replace(checksum=None) == sent


@privileged
@pytest.mark.skipif(sys.platform != "darwin", reason="Linux keeps the header")
@pytest.mark.parametrize("version", [4])
def test_macos_still_changes_the_header(version: int, observer: Observer) -> None:
    """If this fails, `restore_ipv4_header` may have become useless or wrong."""
    with transport.open_channel(PROTOCOL, whole_packets=True) as channel:
        channel.send(whole_packet(46), "127.0.0.1")
    data = observer.socket.recv(100)
    assert (data[2:4], data[6:8]) == (b"\x1a\x00", b"\x00\x40")


@privileged
def test_works_with_select(channel: transport.TransportChannel) -> None:
    assert select.select([channel], [channel], [], 0) == ([], [channel], [])
    channel.send(b"hello", "127.0.0.1")
    assert select.select([channel], [], [], 5) == ([channel], [], [])
    assert channel.receive(timeout=0)[0] == b"hello"


@privileged
def test_a_selector_can_forget_a_closed_channel() -> None:
    with selectors.DefaultSelector() as selector:
        # The second channel usually gets the number of the first one.
        for _ in range(2):
            with transport.open_channel(PROTOCOL) as channel:
                selector.register(channel, selectors.EVENT_READ)
                channel.send(b"hello", "127.0.0.1")
                ((key, _),) = selector.select(TOO_LONG)
                assert key.fileobj is channel
            assert channel.fileno() == -1
            selector.unregister(channel)
            assert len(selector.get_map()) == 0


@privileged
def test_a_closed_channel_takes_no_ttl_or_ecn() -> None:
    channel = transport.open_channel(PROTOCOL)
    channel.close()
    with pytest.raises(transport.ChannelClosedError):
        channel.set_ttl(1)
    with pytest.raises(transport.ChannelClosedError):
        channel.set_ecn(transport.ECN.CE)


@privileged
def test_only_linux_delivers_echo_requests() -> None:
    kinds: list[int] = []
    with transport.open_channel(IPProtocol.ICMP) as channel:
        channel.send(ICMPEchoRequest(payload=b"from this test"), "127.0.0.1")
        # The system answers a request after it has delivered it.
        while ICMPType.ECHO_REPLY not in kinds:
            data, _ = channel.receive(timeout=5)
            if data.endswith(b"from this test"):
                kinds.append(data[0])
    request = [ICMPType.ECHO_REQUEST] if sys.platform == "linux" else []
    assert kinds == [*request, ICMPType.ECHO_REPLY]


@privileged
def test_only_linux_delivers_tcp_and_udp() -> None:
    with (
        transport.open_channel(IPProtocol.UDP) as udp,
        transport.open_channel(IPProtocol.TCP) as tcp,
    ):
        for channel in (udp, tcp):
            segment = bytes(UDP(source=1, destination=9)) + bytes(12)
            channel.send(segment, "127.0.0.1")
            if sys.platform == "linux":
                assert channel.receive(timeout=5)[0] == segment
            else:
                with pytest.raises(TimeoutError):
                    channel.receive(timeout=0.3)
