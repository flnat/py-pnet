"""Channels on virtual interfaces, which exist only in the network of the tests."""

import errno
import os
import signal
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
from pnet.packet import VLAN, Ethernet, EtherType, PacketError

LINUX = sys.platform == "linux"
# Reserved for experiments, so that nothing else sends it.
OURS = 0x88B5
linux_only = pytest.mark.skipif(not LINUX, reason="Linux only")

type Pair = tuple[str, str]


def ip(*arguments: str) -> None:
    subprocess.run(["ip", *arguments], check=True, capture_output=True, text=True)


@pytest.fixture
def pair() -> Iterator[Pair]:
    """Two virtual interfaces. What one of them sends, the other one receives."""
    left, right = "left0", "right0"
    ip("link", "add", left, "type", "veth", "peer", "name", right)
    try:
        for name in (left, right):
            # Without addresses, the system sends nothing on its own.
            ip("link", "set", name, "addrgenmode", "none", "up")
        yield left, right
    finally:
        subprocess.run(["ip", "link", "delete", left], capture_output=True)


def frame(payload: bytes = b"hello", ethertype: int = OURS) -> Ethernet:
    return Ethernet(
        source="02:00:00:00:00:01",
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


def sockets() -> int:
    links = [f"/proc/self/fd/{fd}" for fd in os.listdir("/proc/self/fd")]
    return sum(
        os.readlink(link).startswith("socket:")
        for link in links
        if os.path.islink(link)
    )


def test_an_unknown_interface_is_an_os_error() -> None:
    if not LINUX:
        with pytest.raises(NotImplementedError, match="only on Linux"):
            open_channel("lo0")
        return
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


@linux_only
@pytest.mark.skipif(os.geteuid() == 0, reason="root may open channels")
def test_a_normal_user_gets_a_permission_error() -> None:
    (loopback,) = [i for i in interfaces() if i.is_loopback]
    for interface in ("lo", loopback):
        with pytest.raises(PermissionError) as caught:
            open_channel(interface)
        assert caught.value.errno == errno.EPERM


@pytest.mark.privileged
@linux_only
class TestLinux:
    def test_a_frame_arrives_unchanged_in_both_directions(self, pair: Pair) -> None:
        left, right = pair
        with open_channel(left) as near, open_channel(right) as far:
            for sender, receiver in ((near, far), (far, near)):
                for size in (0, 1, 46, 1500):
                    sent = frame(os.urandom(size))
                    sender.send(sent, timeout=1)
                    received = receiver.receive(timeout=2)
                    assert type(received) is bytes
                    assert Ethernet.parse(received) == sent
            near.send(bytes(frame()))
            assert far.receive(timeout=2) == bytes(frame())
            # A channel does not receive what it sent itself.
            with pytest.raises(TimeoutError):
                near.receive(timeout=0.05)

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
            assert far.receive(timeout=2).hex(" ") == sent.hex(" ")
            sent += bytes(100)
            near.send(sent)
            assert far.receive(timeout=2) == sent
            assert [short.receive(timeout=2) for _ in range(2)][1] == sent[:64]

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

    def test_a_small_buffer_cuts_frames_off(self, pair: Pair) -> None:
        with (
            open_channel(pair[0]) as near,
            open_channel(pair[1], read_buffer_size=64) as far,
        ):
            near.send(frame(bytes(1000)))
            assert far.receive(timeout=2) == bytes(frame(bytes(1000)))[:64]

    def test_a_frame_without_a_whole_header_is_refused(self, pair: Pair) -> None:
        with open_channel(pair[0]) as channel:
            for data in (b"", bytes(13)):
                with pytest.raises(PacketError, match="header of 14 bytes"):
                    channel.send(data)
            channel.send(bytes(frame(b"")))

    def test_a_timeout_ends_on_time(self, pair: Pair) -> None:
        with open_channel(pair[0]) as channel:
            for timeout in (0, 0.05, 0.3):
                start = time.monotonic()
                with pytest.raises(TimeoutError):
                    channel.receive(timeout=timeout)
                assert timeout <= time.monotonic() - start < timeout + 0.1

    def test_frames_stay_valid(self, pair: Pair) -> None:
        with open_channel(pair[0]) as near, open_channel(pair[1]) as far:
            sent = [bytes(frame(bytes([i]) * 100)) for i in range(50)]
            for data in sent:
                near.send(data)
            received = [far.receive(timeout=2) for _ in sent]
        assert received == sent

    def test_ctrl_c_ends_a_wait(self, pair: Pair) -> None:
        with open_channel(pair[0]) as channel:
            thread = later(lambda: os.kill(os.getpid(), signal.SIGINT))
            start = time.monotonic()
            with pytest.raises(KeyboardInterrupt):
                channel.receive()
            assert time.monotonic() - start < 1
            thread.join()
            assert not channel.closed

    def test_iterating_ends_when_the_channel_is_closed(self, pair: Pair) -> None:
        with open_channel(pair[0]) as near, open_channel(pair[1]) as far:
            for i in range(3):
                near.send(frame(bytes([i])))
            thread = later(far.close)
            assert [Ethernet.parse(data).payload for data in far] == [
                b"\0",
                b"\1",
                b"\2",
            ]
            thread.join()

    def test_a_closed_channel_releases_its_socket(self, pair: Pair) -> None:
        before = sockets()
        with open_channel(pair[0]) as channel:
            assert sockets() == before + 1
            assert repr(channel) == '<DatalinkChannel "left0" open>'
            assert channel.interface.name == "left0" and not channel.closed
        assert sockets() == before
        assert repr(channel) == '<DatalinkChannel "left0" closed>' and channel.closed

        channel.close()
        for use in (lambda: channel.send(frame()), channel.receive):
            with pytest.raises(ChannelClosedError):
                use()
        assert list(channel) == []

    def test_a_failed_open_releases_its_socket(self, pair: Pair) -> None:
        (gone,) = [i for i in interfaces() if i.name == pair[0]]
        ip("link", "delete", pair[0])
        before = sockets()
        with pytest.raises(OSError) as caught:
            open_channel(gone)
        assert caught.value.errno == errno.ENODEV
        assert sockets() == before

    def test_an_interface_that_goes_down_is_an_error(self, pair: Pair) -> None:
        with open_channel(pair[0]) as channel:
            thread = later(lambda: ip("link", "set", pair[0], "down"))
            with pytest.raises(OSError) as caught:
                channel.receive(timeout=5)
            assert caught.value.errno == errno.ENETDOWN
            with pytest.raises(OSError) as caught:
                channel.send(frame())
            assert caught.value.errno == errno.ENETDOWN
            thread.join()

    def test_threads_share_a_channel(self, pair: Pair) -> None:
        received: list[bytes] = []
        with open_channel(pair[0]) as near, open_channel(pair[1]) as far:
            threads = [
                threading.Thread(target=lambda: received.extend(far)) for _ in range(3)
            ]
            for thread in threads:
                thread.start()
            sent = [bytes(frame(bytes([i]))) for i in range(100)]
            for data in sent:
                near.send(data)
            time.sleep(0.3)
            far.close()
            for thread in threads:
                thread.join()
        assert sorted(received) == sorted(sent)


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
