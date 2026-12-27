"""Channels on virtual interfaces, which exist only in the network of the tests."""

import errno
import os
import resource
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from ipaddress import ip_interface

import pytest

from pnet.datalink import (
    ChannelClosedError,
    DatalinkChannel,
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
    MACAddress,
    PacketError,
)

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


def is_ours(data: bytes) -> bool:
    return Ethernet.parse(data).source == SOURCE


def receive(channel: DatalinkChannel, timeout: float = 2) -> bytes:
    """The next frame of the tests. macOS may send others on its own."""
    end = time.monotonic() + timeout
    while True:
        data = channel.receive(timeout=max(0, end - time.monotonic()))
        if is_ours(data):
            return data


def frame(payload: bytes = b"hello", ethertype: int = OURS) -> Ethernet:
    return Ethernet(
        source=SOURCE,
        destination="02:00:00:00:00:02",
        ethertype=ethertype,
        payload=payload,
    )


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


def wait_for(condition: Callable[[], bool]) -> None:
    """Returns after 5 seconds at the latest, so that the test can go on and fail."""
    end = time.monotonic() + 5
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


def open_files() -> int:
    return len(os.listdir("/dev/fd"))


def test_an_unknown_interface_is_an_os_error() -> None:
    with pytest.raises(OSError) as caught:
        open_channel("missing0")
    assert caught.value.errno == errno.ENODEV


def test_wrong_arguments_are_refused() -> None:
    for size in (0, 63, 524_289):
        with pytest.raises(ValueError, match="read_buffer_size must be from 64 to"):
            open_channel("lo", read_buffer_size=size)
    with pytest.raises(TypeError):
        open_channel(1)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        DatalinkChannel()


@pytest.mark.skipif(
    os.access("/dev/bpf0", os.R_OK | os.W_OK) if not LINUX else os.geteuid() == 0,
    reason="this user may open channels",
)
def test_a_normal_user_gets_a_permission_error() -> None:
    (loopback,) = [i for i in interfaces() if i.is_loopback]
    for interface in (loopback.name, loopback):
        with pytest.raises(PermissionError) as caught:
            open_channel(interface)
        assert caught.value.errno == (errno.EPERM if LINUX else errno.EACCES)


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


def loopback_frame(port: int, payload: bytes) -> bytes:
    """A frame as py-pnet returns it from the loopback interface of macOS."""
    here = "127.0.0.1"
    udp = UDP(source=9, destination=port, payload=payload)
    packet = IPv4(
        source=here,
        destination=here,
        next_level_protocol=IPProtocol.UDP,
        ttl=64,
        payload=udp.with_checksum(here, here),
    )
    return bytes(12) + EtherType.IPV4.to_bytes(2) + bytes(packet)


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
