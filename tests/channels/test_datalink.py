"""Channels on virtual interfaces, which exist only in the network of the tests."""

import copy
import errno
import fcntl
import json
import os
import pickle
import re
import resource
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from ipaddress import ip_interface
from itertools import count
from pathlib import Path
from typing import Any, NamedTuple

import pytest

from pnet.datalink import (
    ChannelClosedError,
    DatalinkChannel,
    Fanout,
    FanoutType,
    interfaces,
    open_channel,
)
from pnet.packet import (
    UDP,
    VLAN,
    Ethernet,
    EtherType,
    IPProtocol,
    IPv4,
    IPv6,
    MACAddress,
    PacketError,
)
from pnet.pcap import PcapReader
from tests.channels.test_transport import missing_right

LINUX = sys.platform == "linux"
# Seconds that a wait may take too long.
LATE = 0.1
# Reserved for experiments.
OURS = 0x88B5
SOURCE = MACAddress("02:00:00:00:00:01")
linux_only = pytest.mark.skipif(not LINUX, reason="Linux only")
macos_only = pytest.mark.skipif(sys.platform != "darwin", reason="macOS only")

type Pair = tuple[str, str]


def ip(*arguments: str) -> None:
    subprocess.run(["ip", *arguments], check=True, capture_output=True, text=True)


def ifconfig(*arguments: str) -> None:
    command = ["/sbin/ifconfig", *arguments]
    subprocess.run(command, check=True, capture_output=True, text=True)


def delete(name: str) -> None:
    if LINUX:
        ip("link", "delete", name)
    else:
        ifconfig(name, "destroy")


def switch_off(name: str) -> None:
    if LINUX:
        ip("link", "set", name, "down")
    else:
        ifconfig(name, "down")


@pytest.fixture
def pair() -> Iterator[Pair]:
    """Two virtual interfaces. What one of them sends, the other one receives."""
    names = left, right = ("left0", "right0") if LINUX else ("feth70", "feth71")
    created: list[str] = []
    try:
        if LINUX:
            ip("link", "add", left, "type", "veth", "peer", "name", right)
            created.append(left)
            for name in names:
                # Without addresses, the system sends nothing on its own.
                ip("link", "set", name, "addrgenmode", "none", "up")
        else:
            for name in names:
                ifconfig(name, "create")
                created.append(name)
            ifconfig(left, "peer", right)
            for name in names:
                ifconfig(name, "up")
        yield left, right
    finally:
        existing = {name for _, name in socket.if_nameindex()}
        for name in existing.intersection(created):
            delete(name)


class Tunnel(NamedTuple):
    """An interface that carries bare IP packets, and the program behind it."""

    name: str
    # The EtherTypes of the packets that it sends.
    sends: tuple[int, ...]
    # Lets a packet arrive on the interface.
    put: Callable[[bytes], object]
    # Returns the next packet that the interface sent.
    get: Callable[[], bytes]


@pytest.fixture(params=["tun"] if LINUX else ["DLT_RAW", "DLT_NULL"])
def tunnel(request: pytest.FixtureRequest) -> Iterator[Tunnel]:
    both = EtherType.IPV4, EtherType.IPV6
    if sys.platform == "linux":
        file = os.open("/dev/net/tun", os.O_RDWR)
        try:
            set_interface, tun, no_information = 0x400454CA, 1, 0x1000
            settings = struct.pack("16sH22x", b"tun70", tun | no_information)
            fcntl.ioctl(file, set_interface, settings)
            ip("link", "set", "tun70", "addrgenmode", "none", "up")

            def get() -> bytes:
                assert select.select([file], [], [], 2)[0], "nothing was sent"
                return os.read(file, 65_536)

            yield Tunnel("tun70", both, lambda packet: os.write(file, packet), get)
        finally:
            os.close(file)
    elif sys.platform == "darwin":
        control = "com.apple.net.utun_control"
        kind = socket.SYSPROTO_CONTROL
        interface_name, enable_netif = 2, 20
        with socket.socket(socket.PF_SYSTEM, socket.SOCK_DGRAM, kind) as program:
            program.bind(control)
            # Otherwise its frames start with a number for the protocol.
            bare = request.param == "DLT_RAW"
            program.setsockopt(kind, enable_netif, int(bare))
            program.connect(control)
            name = program.getsockopt(kind, interface_name, 32).rstrip(b"\0").decode()
            # macOS sends IPv4 only on an interface with an address.
            ifconfig(name, "inet", "192.0.2.1", "192.0.2.2", "up")
            program.settimeout(2)

            def put(packet: bytes) -> None:
                family = socket.AF_INET if packet[0] >> 4 == 4 else socket.AF_INET6
                program.send(family.to_bytes(4) + packet)

            sends = both if bare else (EtherType.IPV4,)
            yield Tunnel(name, sends, put, lambda: program.recv(65_536)[4:])


def is_ours(data: bytes) -> bool:
    return Ethernet.parse(data).source == SOURCE


def receive(
    channel: DatalinkChannel,
    timeout: float = 2,
    expected: Callable[[bytes], bool] = is_ours,
) -> bytes:
    """The next frame of the tests. macOS may send others on its own."""
    end = time.monotonic() + timeout
    while True:
        data = channel.receive(timeout=max(0, end - time.monotonic()))
        if expected(data):
            return data


def frame(payload: bytes = b"hello", ethertype: int = OURS) -> Ethernet:
    return Ethernet(
        source=SOURCE,
        destination="02:00:00:00:00:02",
        ethertype=ethertype,
        payload=payload,
    )


def datagram(
    source: tuple[str, int], destination: tuple[str, int], payload: bytes
) -> bytes:
    """An IPv4 packet from one address and port to another."""
    udp = UDP(source=source[1], destination=destination[1], payload=payload)
    packet = IPv4(
        source=source[0],
        destination=destination[0],
        next_level_protocol=IPProtocol.UDP,
        payload=udp.with_checksum(source[0], destination[0]),
    )
    return bytes(packet)


def later(action: Callable[[], object], delay: float = 0.1) -> threading.Thread:
    def run() -> None:
        time.sleep(delay)
        action()

    thread = threading.Thread(target=run)
    thread.start()
    return thread


def on_time(shortest: float, wait: Callable[[], object]) -> None:
    """Checks that `wait` takes at least `shortest` seconds, and less than LATE more.

    CI machines can stall, so only one of three runs has to end that early. A wait
    that is late every time still fails.
    """
    times: list[float] = []
    while not times or times[-1] >= shortest + LATE:
        assert len(times) < 3, f"{times} instead of {shortest}"
        start = time.monotonic()
        wait()
        times.append(time.monotonic() - start)
        assert times[-1] >= shortest


def wait_for(condition: Callable[[], bool], timeout: float = 5) -> None:
    """Returns after `timeout` at the latest, so that the test can go on and fail."""
    end = time.monotonic() + timeout
    while not condition() and time.monotonic() < end:
        time.sleep(0.01)


def drain(channel: DatalinkChannel) -> list[bytes]:
    """Every frame that already arrived."""
    frames: list[bytes] = []
    while True:
        try:
            frames.append(channel.receive(timeout=0))
        except TimeoutError:
            return frames


def packet_socket() -> socket.socket:
    # The socket module of macOS has no AF_PACKET.
    return socket.socket(17, socket.SOCK_RAW)


def promiscuity(name: str) -> int:
    """How many programs asked for promiscuous mode."""
    command = ["ip", "-json", "-details", "link", "show", name]
    output = subprocess.run(command, check=True, capture_output=True).stdout
    return int(json.loads(output)[0]["promiscuity"])


def open_files() -> int:
    return len(os.listdir("/dev/fd"))


def example(topic: str, name: str = "eth0") -> str:
    """The code about `topic` in docs/recipes.md, for the interface `name`."""
    page = (Path(__file__).parents[2] / "docs/recipes.md").read_text()
    blocks: list[str] = re.findall(r"```py\n(.*?)```", page, re.DOTALL)
    topics = "capture", "send", "one protocol", "fanout", "without root"
    # A new example needs a test too.
    return dict(zip(topics, blocks, strict=True))[topic].replace('"eth0"', repr(name))


@contextmanager
def running(code: str, output: Path) -> Iterator[None]:
    """Runs an example, and ends it as Ctrl-C does. An error in it fails the test."""
    command = [sys.executable, "-u", "-c", code]
    with output.open("wb") as file, subprocess.Popen(command, stdout=file) as process:
        try:
            yield
            process.send_signal(signal.SIGINT)
            assert process.wait(timeout=10) == -signal.SIGINT
        finally:
            process.kill()


def test_an_unknown_interface_is_an_os_error() -> None:
    with pytest.raises(OSError, match='no network interface "missing0"') as caught:
        open_channel("missing0")
    assert caught.value.errno == errno.ENODEV


def test_wrong_arguments_are_refused() -> None:
    for size in (0, 63, 524_289):
        with pytest.raises(ValueError, match="read_buffer_size must be from 64 to"):
            open_channel("lo", read_buffer_size=size)
    with pytest.raises(
        TypeError, match="^expected a network interface or its name, got int"
    ):
        open_channel(1)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        DatalinkChannel()


@pytest.mark.parametrize(
    "option",
    [
        {"promiscuous": False},
        {"ethertype": EtherType.IPV4},
        {"fanout": Fanout(1, FanoutType.HASH)},
        {"socket_fd": 0},
    ],
)
@pytest.mark.skipif(LINUX, reason="works on Linux")
def test_an_option_that_only_linux_has_is_an_error(option: dict[str, Any]) -> None:
    (name,) = option
    with pytest.raises(NotImplementedError, match=f"{name} works only on Linux"):
        open_channel("lo0", **option)


def test_a_fanout_keeps_its_values() -> None:
    fanout = Fanout(65_535, FanoutType.QM, rollover=True)
    assert fanout.group_id == 65_535 and fanout.type == FanoutType.QM
    assert fanout.rollover and not fanout.defrag
    assert repr(fanout) == "Fanout(group_id=65535, type=5, defrag=False, rollover=True)"
    assert fanout == Fanout(group_id=65_535, type=5, rollover=True)
    assert len({fanout, Fanout(65_535, FanoutType.QM, rollover=True)}) == 1
    assert [Fanout(0, type).type for type in FanoutType] == list(FanoutType)

    for group_id in (-1, 65_536):
        with pytest.raises(ValueError, match="group_id must be between 0 and 65535"):
            Fanout(group_id, FanoutType.HASH)
    # 6 and 7 need a filter program, which pnet cannot attach.
    for type in (-1, FanoutType(6), 7):
        with pytest.raises(ValueError, match="type must be a FanoutType with a name"):
            Fanout(1, type)


def test_a_fanout_can_be_copied() -> None:
    for options in ({"defrag": True}, {"rollover": True}):
        fanout = Fanout(65_535, FanoutType.QM, **options)
        assert copy.copy(fanout) is copy.deepcopy(fanout) is fanout
        for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
            assert pickle.loads(pickle.dumps(fanout, protocol)) == fanout


@linux_only
def test_wrong_options_are_refused() -> None:
    for ethertype in (-1, 0, 3, 0x5FF, 0x1_0000):
        with pytest.raises(ValueError, match="ethertype must be between 0x600 and"):
            open_channel("lo", ethertype=ethertype)
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp,
        open("/dev/null") as file,
    ):
        with pytest.raises(ValueError, match="must have the type SOCK_RAW"):
            open_channel("lo", socket_fd=udp.fileno())
        for number, error in (
            (udp.fileno(), errno.ENOPROTOOPT),
            (file.fileno(), errno.ENOTSOCK),
            (-1, errno.EBADF),
        ):
            with pytest.raises(OSError) as caught:
                open_channel("lo", ethertype=EtherType.IPV4, socket_fd=number)
            assert caught.value.errno == error
        # The caller's own files stay open.
        udp.getsockname()
        file.read()


@pytest.mark.skipif(
    os.access("/dev/bpf0", os.R_OK | os.W_OK) if not LINUX else os.geteuid() == 0,
    reason="this user may open channels",
)
def test_a_normal_user_gets_a_permission_error() -> None:
    (loopback,) = [i for i in interfaces() if i.is_loopback]
    for interface in (loopback.name, loopback):
        with pytest.raises(PermissionError) as caught:
            open_channel(interface)
        number = errno.EPERM if LINUX else errno.EACCES
        assert caught.value.errno == number
        assert caught.value.strerror == f"{os.strerror(number)}: {missing_right()}"


@pytest.mark.privileged
class TestChannels:
    def test_a_frame_arrives_unchanged_in_both_directions(self, pair: Pair) -> None:
        for sender, receiver in (pair, pair[::-1]):
            with open_channel(sender) as near, open_channel(receiver) as far:
                for size in (0, 1, 46, 1500):
                    sent = frame(os.urandom(size))
                    near.send(sent, timeout=1)
                    received = receive(far)
                    assert type(received) is bytes
                    assert Ethernet.parse(received) == sent
                near.send(bytes(frame()))
                assert receive(far) == bytes(frame())

    def test_only_macos_shows_a_channel_its_own_frames(self, pair: Pair) -> None:
        with open_channel(pair[0]) as channel, open_channel(pair[0]) as other:
            channel.send(frame())
            assert receive(other) == bytes(frame())
            if not LINUX:
                assert receive(channel) == bytes(frame())
            with pytest.raises(TimeoutError):
                receive(channel, timeout=0.1)

    @pytest.mark.parametrize(
        "ethertypes",
        [
            [EtherType.VLAN],
            [EtherType.PBRIDGE],
            [EtherType.PBRIDGE, EtherType.VLAN],
        ],
    )
    def test_vlan_tags_stay_in_the_frame(
        self, pair: Pair, ethertypes: list[int]
    ) -> None:
        """Linux takes the outer tag out of a frame that it receives."""
        data, ethertype = b"tagged", OURS
        for vlan, outer in enumerate(reversed(ethertypes)):
            tag = VLAN(
                priority_code_point=5,
                vlan_identifier=vlan,
                ethertype=ethertype,
                payload=data,
            )
            data, ethertype = bytes(tag), outer
        sent = bytes(frame(data, ethertype))
        with (
            open_channel(pair[0]) as near,
            open_channel(pair[1]) as far,
            open_channel(pair[1], read_buffer_size=64) as short,
        ):
            near.send(sent)
            assert receive(far).hex(" ") == sent.hex(" ")
            sent += bytes(100)
            near.send(sent)
            assert receive(far) == sent
            assert [receive(short) for _ in range(2)][1] == sent[:64]

    def test_a_small_buffer_cuts_frames_off(self, pair: Pair) -> None:
        with (
            open_channel(pair[0]) as near,
            open_channel(pair[1], read_buffer_size=64) as far,
        ):
            near.send(frame(bytes(1000)))
            assert receive(far) == bytes(frame(bytes(1000)))[:64]

    def test_a_frame_without_a_whole_header_is_refused(self, pair: Pair) -> None:
        with open_channel(pair[0]) as channel:
            for data in (b"", bytes(13)):
                with pytest.raises(PacketError, match="header of 14 bytes"):
                    channel.send(data)
            channel.send(bytes(frame(b"")))

    def test_a_timeout_ends_on_time(self, pair: Pair) -> None:
        with open_channel(pair[0]) as channel:
            for timeout in (0, 0.05, 0.3):

                def wait(timeout: float = timeout) -> None:
                    with pytest.raises(TimeoutError):
                        receive(channel, timeout=timeout)

                on_time(timeout, wait)

    def test_frames_stay_valid(self, pair: Pair) -> None:
        with open_channel(pair[0]) as near, open_channel(pair[1]) as far:
            sent = [bytes(frame(bytes([i]) * 100)) for i in range(50)]
            for data in sent:
                near.send(data)
            received = [receive(far) for _ in sent]
        assert received == sent

    def test_ctrl_c_ends_a_wait(self, pair: Pair) -> None:
        with open_channel(pair[0]) as channel:

            def wait() -> None:
                thread = later(lambda: os.kill(os.getpid(), signal.SIGINT), 0.1)
                with pytest.raises(KeyboardInterrupt):
                    while True:
                        channel.receive()
                thread.join()

            on_time(0.1, wait)
            assert not channel.closed

    def test_iterating_ends_when_the_channel_is_closed(self, pair: Pair) -> None:
        with open_channel(pair[0]) as near, open_channel(pair[1]) as far:
            for i in range(3):
                near.send(frame(bytes([i])))
            received: list[bytes] = []

            def close_after_the_last_one() -> None:
                wait_for(lambda: len(received) == 3)
                far.close()

            thread = later(close_after_the_last_one)
            for data in far:
                if is_ours(data):
                    received.append(Ethernet.parse(data).payload)
            assert received == [b"\0", b"\1", b"\2"]
            thread.join()

    def test_a_closed_channel_releases_its_file(self, pair: Pair) -> None:
        name = pair[0]
        before = open_files()
        with open_channel(name) as channel:
            assert open_files() == before + 1
            assert repr(channel) == f'<DatalinkChannel "{name}" open>'
            assert channel.interface.name == name and not channel.closed
        assert open_files() == before
        assert repr(channel) == f'<DatalinkChannel "{name}" closed>' and channel.closed

        channel.close()
        for use in (lambda: channel.send(frame()), channel.receive):
            with pytest.raises(ChannelClosedError):
                use()
        assert list(channel) == []

    def test_a_failed_open_releases_its_file(self, pair: Pair) -> None:
        (gone,) = [i for i in interfaces() if i.name == pair[0]]
        delete(pair[0])
        before = open_files()
        with pytest.raises(OSError) as caught:
            open_channel(gone)
        assert caught.value.errno == (errno.ENODEV if LINUX else errno.ENXIO)
        assert open_files() == before

    def test_an_interface_that_goes_down_is_an_error(self, pair: Pair) -> None:
        """On macOS, a channel only notices it when it sends."""
        with open_channel(pair[0]) as channel:
            thread = later(lambda: switch_off(pair[0]))
            if LINUX:
                with pytest.raises(OSError) as caught:
                    channel.receive(timeout=5)
                assert caught.value.errno == errno.ENETDOWN
            thread.join()
            with pytest.raises(OSError) as caught:
                channel.send(frame())
            assert caught.value.errno == errno.ENETDOWN

    def test_threads_share_a_channel(self, pair: Pair) -> None:
        received: list[bytes] = []
        with open_channel(pair[0]) as near, open_channel(pair[1]) as far:
            threads = [
                threading.Thread(target=lambda: received.extend(filter(is_ours, far)))
                for _ in range(3)
            ]
            for thread in threads:
                thread.start()
            sent = [bytes(frame(bytes([i]))) for i in range(100)]
            for data in sent:
                near.send(data)
            wait_for(lambda: len(received) == len(sent))
            time.sleep(0.05)  # for frames that arrive twice
            far.close()
            for thread in threads:
                thread.join()
        assert sorted(received) == sorted(sent)


PAYLOAD = b"through the tunnel"
IN_TUNNELS = [
    (
        EtherType.IPV4,
        bytes(
            IPv4(
                source="192.0.2.1",
                destination="192.0.2.2",
                next_level_protocol=IPProtocol.TEST1,
                payload=PAYLOAD,
            )
        ),
    ),
    (
        EtherType.IPV6,
        bytes(
            IPv6(
                source="2001:db8::1",
                destination="2001:db8::2",
                next_header=IPProtocol.TEST1,
                payload=PAYLOAD,
            )
        ),
    ),
]


@pytest.mark.privileged
class TestTunnel:
    """Frames of these interfaces have no link header, so py-pnet adds one."""

    @pytest.mark.parametrize(("ethertype", "packet"), IN_TUNNELS)
    def test_a_received_packet_gets_a_link_header(
        self, tunnel: Tunnel, ethertype: int, packet: bytes
    ) -> None:
        with (
            open_channel(tunnel.name) as channel,
            open_channel(tunnel.name, read_buffer_size=64) as short,
        ):
            tunnel.put(packet)
            data = receive(channel, expected=lambda data: data.endswith(PAYLOAD))
            assert data == bytes(12) + ethertype.to_bytes(2) + packet
            assert receive(short, expected=lambda cut: cut == data[:64])

    @pytest.mark.parametrize(("ethertype", "packet"), IN_TUNNELS)
    def test_a_sent_packet_loses_its_link_header(
        self, tunnel: Tunnel, ethertype: int, packet: bytes
    ) -> None:
        with open_channel(tunnel.name) as channel:
            for refused in (OURS, *{EtherType.IPV4, EtherType.IPV6} - {*tunnel.sends}):
                with pytest.raises(NotImplementedError, match="sends only IP"):
                    channel.send(frame(packet, refused))
            if ethertype in tunnel.sends:
                channel.send(frame(packet, ethertype))
                while not (sent := tunnel.get()).endswith(PAYLOAD):
                    pass
                assert sent == packet


@pytest.mark.privileged
@linux_only
class TestLinux:
    def test_the_longest_frame_arrives_whole(self) -> None:
        sent = bytes(frame(os.urandom(65_536)))
        with open_channel("lo") as channel, open_channel("lo") as other:
            channel.send(sent)
            assert channel.receive(timeout=2) == sent
            with pytest.raises(TimeoutError):
                channel.receive(timeout=0.05)
            # Other channels see the frame on its way out and on its way in.
            assert [other.receive(timeout=2) for _ in range(2)] == [sent, sent]
            with pytest.raises(TimeoutError):
                other.receive(timeout=0.05)
            with pytest.raises(OSError) as caught:
                channel.send(sent + b"!")
            assert caught.value.errno == errno.EMSGSIZE

    def test_promiscuous_mode_is_on_until_the_channel_closes(self, pair: Pair) -> None:
        assert promiscuity(pair[0]) == 0
        with open_channel(pair[0]):
            assert promiscuity(pair[0]) == 1
            with open_channel(pair[0], promiscuous=False):
                assert promiscuity(pair[0]) == 1
        with open_channel(pair[0], promiscuous=False):
            assert promiscuity(pair[0]) == 0

    def test_an_ethertype_receives_only_its_payloads(self, pair: Pair) -> None:
        with (
            open_channel(pair[0]) as near,
            open_channel(pair[1], ethertype=OURS) as far,
            open_channel(pair[1], ethertype=OURS, read_buffer_size=64) as short,
            open_channel(pair[0], ethertype=OURS) as sender,
            open_channel(pair[1], ethertype=EtherType.VLAN) as tagged,
        ):
            near.send(frame(b"other", ethertype=0x88B6))
            near.send(frame(b"first"))
            tag = VLAN(vlan_identifier=5, ethertype=OURS, payload=b"tagged")
            near.send(frame(bytes(tag), ethertype=EtherType.VLAN))
            near.send(frame(bytes(100)))
            expected = [b"first", b"tagged", bytes(100)]
            assert [far.receive(timeout=2) for _ in expected] == expected
            assert [short.receive(timeout=2) for _ in expected][2] == bytes(64)
            # Linux removes the tag first, so that no frame has this protocol.
            for channel in (far, sender, tagged):
                with pytest.raises(TimeoutError):
                    channel.receive(timeout=0.05)
            with pytest.raises(NotImplementedError, match="only receives"):
                far.send(frame())

    @pytest.mark.parametrize("type", FanoutType)
    def test_a_group_receives_each_frame_once(
        self, pair: Pair, type: FanoutType
    ) -> None:
        fanout = Fanout(group_id=7, type=type)
        with (
            open_channel(pair[0]) as near,
            open_channel(pair[1], fanout=fanout) as first,
            open_channel(pair[1], fanout=fanout) as second,
            open_channel(pair[1]) as other,
        ):
            sent = [bytes(frame(bytes([i]))) for i in range(20)]
            for data in sent:
                near.send(data)
            assert [other.receive(timeout=2) for _ in sent] == sent
            shares = [drain(first), drain(second)]
            assert sorted(shares[0] + shares[1]) == sent
            if type == FanoutType.LB:
                assert [len(share) for share in shares] == [10, 10]
            for name, options in (
                (pair[1], {"fanout": Fanout(7, type, defrag=True)}),
                (pair[1], {"fanout": fanout, "ethertype": OURS}),
                (pair[0], {"fanout": fanout}),
                (pair[1], {"fanout": Fanout(8, FanoutType.ROLLOVER, rollover=True)}),
            ):
                with pytest.raises(OSError) as caught:
                    open_channel(name, **options)
                assert caught.value.errno == errno.EINVAL

    def test_linux_gets_the_options_of_a_group(self, pair: Pair) -> None:
        packet_fanout = 18
        for flags, options in (
            (0, {}),
            (0x8000, {"defrag": True}),
            (0x1000, {"rollover": True}),
            (0x9000, {"defrag": True, "rollover": True}),
        ):
            with packet_socket() as ours:
                fanout = Fanout(300, FanoutType.CPU, **options)
                with open_channel(pair[0], fanout=fanout, socket_fd=ours.fileno()):
                    value = ours.getsockopt(263, packet_fanout)
                    assert value & 0xFFFF_FFFF == 300 | (FanoutType.CPU | flags) << 16

    def test_a_socket_of_the_caller_stays_open(self, pair: Pair) -> None:
        with (
            open_channel(pair[0]) as near,
            packet_socket() as ours,
        ):
            before = open_files()
            with open_channel(pair[1], socket_fd=ours.fileno()) as channel:
                tag = VLAN(vlan_identifier=5, ethertype=OURS, payload=b"tagged")
                sent = frame(bytes(tag), ethertype=EtherType.VLAN)
                near.send(sent)
                assert channel.receive(timeout=2) == bytes(sent)
                channel.send(frame())
                assert near.receive(timeout=2) == bytes(frame())
            assert open_files() == before
            assert ours.getsockname()[0] == pair[1]

            (gone,) = [i for i in interfaces() if i.name == pair[1]]
            near.close()
            delete(pair[0])
            before = open_files()
            with pytest.raises(OSError) as caught:
                open_channel(gone, socket_fd=ours.fileno())
            assert caught.value.errno == errno.ENODEV
            assert open_files() == before
            ours.getsockname()

    def test_the_example_without_root_gives_up_every_right(self, pair: Pair) -> None:
        code = example("without root", pair[0])
        code += "\nprint(os.getresuid(), os.getresgid(), os.getgroups())"
        with (
            open_channel(pair[1]) as far,
            subprocess.Popen(
                [sys.executable, "-c", code],
                stdout=subprocess.PIPE,
                text=True,
                extra_groups=[4],
            ) as process,
        ):
            end = time.monotonic() + 30
            while process.poll() is None and time.monotonic() < end:
                far.send(frame())
                time.sleep(0.05)
            process.kill()
            output, _ = process.communicate()
        assert output.splitlines() == [
            repr(bytes(frame())),
            "(1000, 1000, 1000) (1000, 1000, 1000) []",
        ]

    def test_a_socket_of_root_works_without_root(self, pair: Pair) -> None:
        code = """if True:
            import os, socket, sys
            from pnet.datalink import open_channel
            ours = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
            os.setresuid(65534, 65534, 65534)
            try:
                open_channel(sys.argv[1])
            except PermissionError:
                pass
            else:
                sys.exit("still root")
            with open_channel(sys.argv[1], socket_fd=ours.fileno()) as channel:
                channel.send(bytes.fromhex(sys.argv[2]))
        """
        with open_channel(pair[1]) as far:
            command = [sys.executable, "-c", code, pair[0], bytes(frame()).hex()]
            subprocess.run(command, check=True, timeout=30)
            assert far.receive(timeout=2) == bytes(frame())


@pytest.mark.privileged
class TestExamples:
    """The code in docs/recipes.md that opens channels."""

    @pytest.mark.parametrize(
        "topic", ["capture", pytest.param("one protocol", marks=linux_only)]
    )
    def test_ipv4_packets_are_printed_until_ctrl_c(
        self, pair: Pair, topic: str, tmp_path: Path
    ) -> None:
        output = tmp_path / "output"
        ethertype, packet = IN_TUNNELS[0]
        # macOS may send other packets on its own.
        line = "192.0.2.1 -> 192.0.2.2\n"
        with open_channel(pair[1]) as far, running(example(topic, pair[0]), output):

            def arrived() -> bool:
                far.send(frame())
                far.send(frame(packet, ethertype))
                return line in output.read_text()

            wait_for(arrived, timeout=30)
        assert line in output.read_text()

    def test_a_channel_is_saved_until_ctrl_c(self, pair: Pair, tmp_path: Path) -> None:
        page = (Path(__file__).parents[2] / "docs/captures.md").read_text()
        [code] = re.findall(r"```py\n([^`]*open_channel[^`]*)```", page)
        path = tmp_path / "new.pcap"
        code = code.replace('"eth0"', repr(pair[0])).replace(
            '"new.pcap"', f"{str(path)!r}"
        )
        start = time.time_ns()
        with open_channel(pair[1]) as far, running(code, tmp_path / "output"):

            def is_saved() -> bool:
                # Python's file writes when its buffer is full.
                for _ in range(100):
                    far.send(frame())
                return path.exists() and path.stat().st_size > 0

            wait_for(is_saved, timeout=30)
        with PcapReader(path) as reader:
            times = [p.time_ns or 0 for p in reader if p == bytes(frame())]
        assert times and start < times[0] <= times[-1] < time.time_ns()

    def test_a_sent_packet_is_captured(self) -> None:
        command = [sys.executable, "-c", example("send")]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        assert result.stdout == "captured\n", result.stderr

    @linux_only
    def test_processes_share_connections(self, pair: Pair, tmp_path: Path) -> None:
        code = example("fanout", pair[0])
        outputs = tmp_path / "first", tmp_path / "second"
        client, server = "192.0.2.1", "192.0.2.2"

        def shares() -> list[Counter[str]]:
            return [Counter(output.read_text().split()) for output in outputs]

        with (
            open_channel(pair[1]) as far,
            running(code, outputs[0]),
            running(code, outputs[1]),
        ):
            ports = count(1024)

            def both_print() -> bool:
                packet = datagram((client, next(ports)), (server, 53), b"")
                far.send(frame(packet, EtherType.IPV4))
                return all(shares())

            # A process that prints something belongs to the group.
            wait_for(both_print, timeout=30)
            # A question, its answer and another question for each connection. Their
            # length tells the connections apart: 42 bytes of headers and the data.
            for size in range(1, 21):
                ends = (client, 1024 + size), (server, 53)
                for source, destination in (ends, ends[::-1], ends):
                    packet = datagram(source, destination, bytes(size))
                    far.send(frame(packet, EtherType.IPV4))
            lengths = [str(42 + size) for size in range(1, 21)]
            wait_for(
                lambda: all(
                    sum(share[length] for share in shares()) == 3 for length in lengths
                )
            )
        for length in lengths:
            assert sorted(share[length] for share in shares()) == [0, 3]
        assert all(any(share[length] for length in lengths) for share in shares())


def loopback_frame(port: int, payload: bytes) -> bytes:
    """A frame as py-pnet returns it from the loopback interface of macOS."""
    here = "127.0.0.1"
    packet = datagram((here, 9), (here, port), payload)
    return bytes(12) + EtherType.IPV4.to_bytes(2) + packet


@pytest.mark.privileged
@macos_only
class TestMacOS:
    """Frames of the loopback interface have no link header on macOS."""

    @pytest.mark.parametrize(
        ("family", "address", "ethertype", "version"),
        [
            (socket.AF_INET, "127.0.0.1", EtherType.IPV4, 4),
            (socket.AF_INET6, "::1", EtherType.IPV6, 6),
        ],
    )
    def test_a_packet_of_the_system_gets_a_link_header(
        self, family: int, address: str, ethertype: int, version: int
    ) -> None:
        payload = os.urandom(100)
        with (
            open_channel("lo0") as channel,
            socket.socket(family, socket.SOCK_DGRAM) as server,
            socket.socket(family, socket.SOCK_DGRAM) as client,
        ):
            server.bind((address, 0))
            client.sendto(payload, server.getsockname())
            time.sleep(0.2)
            (data,) = [data for data in drain(channel) if data.endswith(payload)]
        assert data[:12] == bytes(12)
        assert Ethernet.parse(data).ethertype == ethertype
        assert Ethernet.parse(data).payload[0] >> 4 == version

    def test_an_ipv4_packet_reaches_its_socket(self) -> None:
        with (
            open_channel("lo0") as channel,
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server,
        ):
            server.bind(("127.0.0.1", 0))
            server.settimeout(5)
            port = server.getsockname()[1]
            # The longest packet that the interface takes has 16384 bytes.
            for size in (0, 1, 1000, 16_384 - 28):
                sent = loopback_frame(port, os.urandom(size))
                channel.send(sent)
                assert server.recv(65_536) == sent[42:]
                time.sleep(0.1)
                assert [data for data in drain(channel) if data == sent] == [sent]
            with pytest.raises(OSError) as caught:
                channel.send(loopback_frame(port, bytes(17_000)))
            assert caught.value.errno == errno.EMSGSIZE

    def test_other_packets_are_refused(self) -> None:
        with open_channel("lo0") as channel:
            for ethertype in (EtherType.IPV6, OURS):
                with pytest.raises(NotImplementedError, match="only IPv4 packets"):
                    channel.send(frame(ethertype=ethertype))

    def test_a_deleted_interface_ends_a_wait(self, pair: Pair) -> None:
        with open_channel(pair[0]) as channel:
            thread = later(lambda: delete(pair[0]))
            with pytest.raises(OSError) as caught:
                while True:
                    channel.receive(timeout=5)
            assert caught.value.errno == errno.ENXIO
            thread.join()

    def test_many_open_files_are_an_error(self) -> None:
        """Without the check, pnet would end the whole process."""
        limits = resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE, (2048, limits[1]))
        files: list[int] = []
        try:
            while not files or files[-1] < 1023:
                files.append(os.open("/dev/null", os.O_RDONLY))
            with pytest.raises(OSError) as caught:
                open_channel("lo0")
            assert caught.value.errno == errno.EMFILE
            os.close(files.pop())
            open_channel("lo0").close()
        finally:
            for file in files:
                os.close(file)
            resource.setrlimit(resource.RLIMIT_NOFILE, limits)


@pytest.mark.privileged
@linux_only
class TestInterfaces:
    def test_a_tunnel_has_no_hardware_address(self) -> None:
        """Linux reports the 4 bytes of its IP address instead."""
        ends = ["local", "192.0.2.1", "remote", "192.0.2.2"]
        ip("link", "add", "tunnel0", "type", "sit", *ends)
        try:
            (tunnel,) = [i for i in interfaces() if i.name == "tunnel0"]
            assert tunnel.mac is None
            # Linux gives it a link type of its own, which py-pnet does not know.
            with pytest.raises(NotImplementedError, match="link type 776"):
                open_channel(tunnel)
            open_channel(tunnel, ethertype=EtherType.IPV6).close()
        finally:
            ip("link", "delete", "tunnel0")

    def test_a_label_is_not_an_interface(self, pair: Pair) -> None:
        ip("address", "add", "192.0.2.8/24", "dev", pair[0])
        ip("address", "add", "192.0.2.9/24", "dev", pair[0], "label", f"{pair[0]}:1")
        names = [interface.name for interface in interfaces()]
        assert f"{pair[0]}:1" not in names
        (left,) = [i for i in interfaces() if i.name == pair[0]]
        expected = {ip_interface("192.0.2.8/24"), ip_interface("192.0.2.9/24")}
        assert set(left.ips) == expected
        assert left.mac is not None
