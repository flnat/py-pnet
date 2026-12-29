"""`PcapWriter`. The tests take its files apart byte by byte, or give them to others."""

import contextlib
import errno
import gc
import io
import os
import shutil
import signal
import struct
import subprocess
import sys
import threading
import time
import weakref
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from scapy.utils import RawPcapReader

from pnet.packet import UDP, Ethernet, EtherType, IPProtocol, IPv4
from pnet.pcap import CapturedPacket, LinkType, PcapReader, PcapWriter
from tests.captures.files import FILE, NANOSECONDS, Item, facts, header, pcap, record

LAST_TIME = 4_294_967_295_999_999_999
LIMITS = {1: 262_144, 101: 262_144, 231: 2**27, 249: 2**20, 279: 2**23}
FRAME = Ethernet(
    source="02:00:00:00:00:01",
    destination="02:00:00:00:00:02",
    ethertype=EtherType.IPV4,
    payload=IPv4(
        source="192.0.2.1",
        destination="192.0.2.2",
        next_level_protocol=IPProtocol.UDP,
        payload=UDP(source=1000, destination=2000, payload=b"hello"),
    ),
)
BROKEN = "the file raised an error before, so it can end inside a packet"

times = st.integers(0, LAST_TIME)


def start(link_type: int = 1) -> bytes:
    """The header that the writer should write."""
    return header("<", NANOSECONDS, link_type, limit=LIMITS.get(link_type, 262_144))


def entry(data: bytes, time_ns: int, original_length: int | None = None) -> bytes:
    """A packet as it should be in the file."""
    size = len(data) if original_length is None else original_length
    return record(Item(time_ns // 10**9, time_ns % 10**9, data, size))


def captured(data: bytes, link_type: int = 1, time_ns: int = 7) -> CapturedPacket:
    return CapturedPacket(data, time_ns=time_ns, link_type=link_type)


def is_packet(data: bytes) -> bool:
    """Whether the writer passed a packet, and not the header or nothing."""
    return len(data) > 0 and bytes(data[:4]) != start()[:4]


@given(st.lists(st.tuples(st.binary(max_size=300), times, st.integers(0, 2**31))))
def test_the_file_holds_exactly_what_was_passed(
    packets: list[tuple[bytes, int, int]],
) -> None:
    file = io.BytesIO()
    with PcapWriter(file) as writer:
        for data, time_ns, cut in packets:
            writer.write(data, time_ns=time_ns, original_length=len(data) + cut)
    entries = [entry(data, time, len(data) + cut) for data, time, cut in packets]
    assert file.getvalue() == start() + b"".join(entries)


@given(
    st.lists(st.tuples(st.binary(max_size=99), times, st.integers(0, 2**32 - 1))),
    st.integers(0, 2**16 - 1),
)
def test_a_copy_of_a_capture_is_the_same(
    packets: list[tuple[bytes, int, int]], link_type: int
) -> None:
    # Any original size, because a file can state one below that of the packet.
    items = [Item(time // 10**9, time % 10**9, data, n) for data, time, n in packets]
    original = pcap(items, "<", NANOSECONDS, link_type)
    copy = io.BytesIO()
    with PcapWriter(copy) as writer:
        for packet in PcapReader(io.BytesIO(original)):
            writer.write(packet)
        assert writer.link_type == (link_type if packets else None)
    again = [facts(packet) for packet in PcapReader(io.BytesIO(copy.getvalue()))]
    assert again == [(data, time, link_type, size) for data, time, size in packets]


def test_a_packet_gets_the_current_time() -> None:
    file = io.BytesIO()
    writer = PcapWriter(file)
    before = time.time_ns()
    writer.write(FRAME)
    writer.write(captured(b"abc"), time_ns=5, original_length=9)
    after = time.time_ns()
    first, second = PcapReader(io.BytesIO(file.getvalue()))
    assert first.time_ns is not None and before <= first.time_ns <= after
    assert Ethernet.parse(first) == FRAME
    assert facts(second) == (b"abc", 5, 1, 9)


@pytest.mark.parametrize("link_type", [None, 1, 249])
@pytest.mark.parametrize("end", ["close", "flush", "with"])
def test_a_capture_without_packets(end: str, link_type: int | None) -> None:
    file = io.BytesIO()
    writer = PcapWriter(file, link_type=link_type)
    assert writer.link_type == link_type
    assert file.getvalue() == (b"" if link_type is None else start(link_type))
    if end == "with":
        with writer:
            pass
    else:
        getattr(writer, end)()
    assert file.getvalue() == start(link_type or 1)
    assert writer.link_type == link_type or 1
    assert list(PcapReader(io.BytesIO(file.getvalue()))) == []


@pytest.mark.parametrize("link_type", LIMITS)
def test_the_header_states_the_limit_of_the_link_type(link_type: int) -> None:
    file = io.BytesIO()
    PcapWriter(file, link_type=link_type)
    assert file.getvalue() == start(link_type)


def test_the_first_packet_decides_the_link_type() -> None:
    file = io.BytesIO()
    writer = PcapWriter(file)
    writer.write(captured(b"abc", LinkType.RAW))
    assert writer.link_type == LinkType.RAW
    # Only a captured packet knows its link type.
    writer.write(b"xyz", time_ns=1)
    assert file.getvalue() == start(101) + entry(b"abc", 7) + entry(b"xyz", 1)


@pytest.mark.parametrize("decided_by", ["argument", "first packet", "flush"])
def test_another_link_type_is_refused(decided_by: str) -> None:
    file = io.BytesIO()
    writer = PcapWriter(file, link_type=1 if decided_by == "argument" else None)
    if decided_by == "first packet":
        writer.write(b"")
    elif decided_by == "flush":
        writer.flush()
    before = file.getvalue()
    with pytest.raises(ValueError) as caught:
        writer.write(captured(b"abc", 113))
    assert str(caught.value) == "the packet has the link type 113, but the file has 1"
    assert file.getvalue() == before
    writer.write(captured(b"abc", 1))
    assert file.getvalue() == before + entry(b"abc", 7)


@pytest.mark.parametrize(
    ("packet", "options", "message"),
    [
        (b"abc", {"time_ns": -1}, f"time_ns must be from 0 to {LAST_TIME}, got -1"),
        (
            b"abc",
            {"time_ns": LAST_TIME + 1},
            f"time_ns must be from 0 to {LAST_TIME}, got 4294967296000000000",
        ),
        (
            captured(b"abc", time_ns=-(2**70)),
            {},
            f"time_ns must be from 0 to {LAST_TIME}, got {-(2**70)}",
        ),
        (
            CapturedPacket(b"abc", time_ns=None, link_type=1),
            {},
            "the captured packet has no time. Pass time_ns",
        ),
        (
            b"abc",
            {"original_length": 2},
            "original_length must be from 3 to 4294967295, got 2",
        ),
        (
            captured(b"abc"),
            {"original_length": 2**32},
            "original_length must be from 3 to 4294967295, got 4294967296",
        ),
        (
            bytes(262_145),
            {},
            "a packet of the link type 1 can have 262144 bytes, got 262145",
        ),
        (
            captured(bytes(2**20 + 1), 249),
            {},
            "a packet of the link type 249 can have 1048576 bytes, got 1048577",
        ),
    ],
)
def test_impossible_values_change_nothing(
    packet: bytes, options: dict[str, int], message: str
) -> None:
    file = io.BytesIO()
    writer = PcapWriter(file)
    with pytest.raises(ValueError) as caught:
        writer.write(packet, **options)
    assert str(caught.value) == message
    assert file.getvalue() == b"" and writer.link_type is None
    writer.write(captured(b"", 113))
    assert file.getvalue() == start(113) + entry(b"", 7)


# The largest one takes several times 128 MiB of memory.
@pytest.mark.parametrize("link_type", sorted(LIMITS.keys() - {231}))
def test_the_largest_packet_fits(link_type: int) -> None:
    file = io.BytesIO()
    PcapWriter(file).write(captured(bytes(LIMITS[link_type]), link_type))
    [packet] = PcapReader(io.BytesIO(file.getvalue()))
    assert len(packet) == LIMITS[link_type]


@pytest.mark.parametrize("wrong", [-1, 2**16, 2**70])
def test_a_wrong_link_type_does_not_empty_the_file(tmp_path: Path, wrong: int) -> None:
    path = tmp_path / "capture.pcap"
    path.write_bytes(FILE)
    with pytest.raises(ValueError) as caught:
        PcapWriter(path, link_type=wrong)
    assert str(caught.value) == f"link_type must be from 0 to 65535, got {wrong}"
    with pytest.raises(TypeError):
        PcapWriter(path, link_type="ETHERNET")  # type: ignore[arg-type]
    assert path.read_bytes() == FILE


@pytest.mark.parametrize("name", ["capture.pcapng", "CAPTURE.PCAPNG"])
def test_a_pcapng_name_is_refused(tmp_path: Path, name: str) -> None:
    path = tmp_path / name
    for form in (path, str(path)):
        with pytest.raises(ValueError) as caught:
            PcapWriter(form)
    message = "py-pnet cannot write .pcapng files. Use a name that ends in .pcap"
    assert str(caught.value) == message
    assert not path.exists()


@pytest.mark.parametrize("buffering", [0, -1])
def test_nothing_is_added_to_a_capture(tmp_path: Path, buffering: int) -> None:
    path = tmp_path / "capture.pcap"
    path.write_bytes(FILE)
    with open(path, "ab", buffering=buffering) as file:
        with pytest.raises(ValueError) as caught:
            PcapWriter(file, link_type=1)
    assert str(caught.value) == (
        "a capture has to begin at the start of the file, "
        f"but the file is at {len(FILE)}"
    )
    assert path.read_bytes() == FILE
    # Appending to a new file is fine.
    path.write_bytes(b"")
    with open(path, "ab", buffering=buffering) as file, PcapWriter(file):
        pass
    assert path.read_bytes() == start()


def test_a_path_is_overwritten_and_closed(tmp_path: Path) -> None:
    path = tmp_path / "capture.pcap"
    path.write_bytes(bytes(1000))
    for form in (path, str(path)):
        with PcapWriter(form) as writer:
            writer.write(b"abc", time_ns=1)
            assert not writer.closed
        assert writer.closed
        assert path.read_bytes() == start() + entry(b"abc", 1)


def test_an_open_file_stays_open() -> None:
    file = io.BytesIO()
    with PcapWriter(file) as writer:
        writer.write(b"abc", time_ns=1)
    assert not file.closed


def test_a_closed_writer_raises() -> None:
    file = io.BytesIO()
    writer = PcapWriter(file)
    writer.close()
    writer.close()
    for call in (partial(writer.write, b"abc"), writer.flush):
        with pytest.raises(ValueError, match=r"^the writer is closed$"):
            call()
    assert file.getvalue() == start()


def test_other_programs_see_a_packet_after_flush(tmp_path: Path) -> None:
    path = tmp_path / "capture.pcap"
    code = "import sys; print(len(open(sys.argv[1], 'rb').read()))"
    with PcapWriter(path) as writer:
        for count in (1, 2):
            writer.write(b"abc")
            writer.flush()
            size = subprocess.check_output([sys.executable, "-c", code, str(path)])
            assert int(size) == 24 + count * 19


def test_scapy_reads_the_same(tmp_path: Path) -> None:
    path = str(tmp_path / "capture.pcap")
    packets = [(bytes([n]) * n, 10**18 + 1_234_567_891 * n, 2 * n) for n in range(99)]
    with PcapWriter(path) as writer:
        for data, time_ns, size in packets:
            writer.write(data, time_ns=time_ns, original_length=size)
    with RawPcapReader(path) as reader:
        assert reader.nano and reader.linktype == 1
        theirs = [(p, i.sec * 10**9 + i.usec, i.wirelen) for p, i in reader]
    assert theirs == packets


needs_tcpdump = pytest.mark.skipif(
    not shutil.which("tcpdump"), reason="tcpdump is not installed"
)


@needs_tcpdump
def test_tcpdump_prints_the_packets(tmp_path: Path) -> None:
    path = str(tmp_path / "capture.pcap")
    with PcapWriter(path) as writer:
        writer.write(FRAME, time_ns=1_700_000_000_123_456_789)
        writer.write(bytes(FRAME)[:40], time_ns=LAST_TIME // 2, original_length=47)
    command = ["tcpdump", "-nn", "-tt", "-r", path]
    lines = subprocess.check_output(command, text=True).splitlines()
    assert lines[0] == (
        "1700000000.123456 IP 192.0.2.1.1000 > 192.0.2.2.2000: UDP, length 5"
    )
    assert lines[1].startswith("2147483647.999999 IP ") and len(lines) == 2


@needs_tcpdump
@pytest.mark.parametrize("link_type", [None, 113])
def test_tcpdump_reads_an_empty_capture(tmp_path: Path, link_type: int | None) -> None:
    path = str(tmp_path / "capture.pcap")
    PcapWriter(path, link_type=link_type).close()
    assert subprocess.check_output(["tcpdump", "-r", path]) == b""


@needs_tcpdump
def test_libpcap_reads_a_large_packet_whole(tmp_path: Path) -> None:
    path, copy = str(tmp_path / "large.pcap"), tmp_path / "copy.pcap"
    data = os.urandom(300_000)
    with PcapWriter(path) as writer:
        writer.write(captured(data, LinkType.USBPCAP))
    subprocess.check_call(["tcpdump", "-r", path, "-w", str(copy)])
    with PcapReader(copy) as reader:
        assert [bytes(packet) for packet in reader] == [data]


class Disk(io.RawIOBase):
    """A raw file that takes a few bytes at a time, and only as many as fit."""

    def __init__(self, room: int, step: int = 10**9) -> None:
        self.room, self.step, self.data = room, step, b""

    def writable(self) -> bool:
        return True

    def write(self, data: Any, /) -> int:
        size = min(len(data), self.room, self.step)
        if data and not size:
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        self.data += bytes(data[:size])
        self.room -= size
        return size


def test_a_file_can_take_a_part_at_a_time() -> None:
    disk = Disk(10**9, step=7)
    with PcapWriter(disk) as writer:
        writer.write(b"abc", time_ns=1)
        writer.write(b"xyz", time_ns=2)
    assert disk.data == start() + entry(b"abc", 1) + entry(b"xyz", 2)


# Places in the header, in the first packet and in the second one.
@pytest.mark.parametrize("room", [0, 10, 30, 60])
@pytest.mark.parametrize("buffer", [None, 1, 1000])
@pytest.mark.parametrize("ours", [False, True])
def test_a_full_disk(
    room: int,
    buffer: int | None,
    ours: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    disk = Disk(room)
    file: Any = io.BufferedWriter(disk, buffer) if buffer else disk
    if ours:
        monkeypatch.setattr(io, "open", lambda *_: file)
    writer = PcapWriter(tmp_path / "capture.pcap" if ours else file)
    with pytest.raises(OSError) as caught:
        for number in range(3):
            writer.write(bytes([number]) * 24, time_ns=1)
            writer.flush()
    assert caught.value.errno == errno.ENOSPC

    # There is room again, but the file ends inside a packet or the header.
    left, disk.room = disk.data, 10**9
    for call in (partial(writer.write, b"abc"), writer.flush):
        with pytest.raises(ValueError) as refused:
            call()
        assert str(refused.value) == BROKEN
    writer.close()
    writer.close()
    assert writer.closed and file.closed is ours
    if not (ours and buffer):
        assert disk.data == left
    # Python's own file still writes what it has when it is closed.
    whole = start() + b"".join(entry(bytes([number]) * 24, 1) for number in range(3))
    assert whole.startswith(disk.data)


def test_an_error_while_closing_is_passed_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for room in (0, 30):
        file = io.BufferedWriter(Disk(room))
        monkeypatch.setattr(io, "open", lambda *_, file=file: file)
        writer = PcapWriter(tmp_path / "capture.pcap")
        writer.write(b"abc")
        with pytest.raises(OSError):
            writer.close()
        assert writer.closed and file.closed
        writer.close()


def test_a_path_is_closed_if_close_cannot_write_the_header(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    disk = Disk(10)
    monkeypatch.setattr(io, "open", lambda *_: disk)
    writer = PcapWriter(tmp_path / "capture.pcap")
    with pytest.raises(OSError):
        writer.close()
    assert writer.closed and disk.closed
    writer.close()
    assert disk.data == start()[:10]


def test_a_path_is_closed_if_the_header_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    disk = Disk(10)
    monkeypatch.setattr(io, "open", lambda *_: disk)
    with pytest.raises(OSError):
        PcapWriter(tmp_path / "capture.pcap", link_type=1)
    assert disk.closed


def test_a_path_that_cannot_be_opened(tmp_path: Path) -> None:
    with pytest.raises(IsADirectoryError):
        PcapWriter(tmp_path)


def test_an_interrupted_write_breaks_the_file() -> None:
    class Interrupted(io.BytesIO):
        def write(self, data: Any, /) -> int:
            if is_packet(data):
                super().write(data[:5])
                raise KeyboardInterrupt
            return super().write(data)

    file = Interrupted()
    writer = PcapWriter(file, link_type=1)
    with pytest.raises(KeyboardInterrupt):
        writer.write(b"abc")
    with pytest.raises(ValueError):
        writer.write(b"abc")
    writer.close()
    assert file.getvalue()[:24] == start() and len(file.getvalue()) == 29


def test_a_file_must_take_bytes(tmp_path: Path) -> None:
    path = tmp_path / "capture.pcap"
    path.write_bytes(FILE)
    with open(tmp_path / "text.pcap", "w") as text:
        with pytest.raises(TypeError) as caught:
            PcapWriter(text)  # type: ignore[arg-type]
    message = 'the file is open as text. Open it with the mode "wb"'
    assert str(caught.value) == message
    for buffering in (0, -1):
        with open(path, "rb", buffering=buffering) as file:
            with pytest.raises(io.UnsupportedOperation):
                PcapWriter(file)
    for wrong in (b"capture.pcap", 3, None):
        kind = type(wrong).__name__
        with pytest.raises(TypeError) as caught:
            PcapWriter(wrong)  # type: ignore[arg-type]
        assert (
            str(caught.value) == f"expected a path or an open binary file, got {kind}"
        )


@pytest.mark.parametrize("wrong", ["abc", 5, None, [1]])
def test_a_packet_must_be_bytes(wrong: Any) -> None:
    file = io.BytesIO()
    with pytest.raises(TypeError):
        PcapWriter(file).write(wrong)
    assert file.getvalue() == b""


@pytest.mark.parametrize("answer", [None, "yes", -1, 10**9, True, False])
def test_objects_with_other_answers_took_everything(answer: Any) -> None:
    class Collector:
        data = b""

        def write(self, data: bytes, /) -> Any:
            self.data += data
            return answer

    file = Collector()
    with PcapWriter(file) as writer:
        writer.write(b"abc", time_ns=1)
        writer.flush()
    assert file.data == start() + entry(b"abc", 1)


def test_a_file_that_takes_nothing_is_an_error() -> None:
    class Stuck:
        def write(self, data: bytes, /) -> int:
            return 0

    writer = PcapWriter(Stuck())
    with pytest.raises(OSError, match="the file takes no more data"):
        writer.write(b"abc")
    writer.close()


def test_the_end_of_an_iterator_is_an_error() -> None:
    class File(io.BytesIO):
        """Its methods forget that `next` can raise an error."""

        broken = ""

        def end(self, name: str) -> None:
            if name == self.broken:
                next(iter(()))

        def tell(self) -> int:
            self.end("tell")
            return super().tell()

        def write(self, data: Any, /) -> int:
            self.end("write")
            return super().write(data)

        def flush(self) -> None:
            self.end("flush")

    def check(call: Callable[[], object]) -> None:
        with pytest.raises(RuntimeError) as caught:
            call()
        assert str(caught.value) == "the file raised StopIteration"
        assert isinstance(caught.value.__cause__, StopIteration)

    file = File()
    writer = PcapWriter(file)
    writer.write(b"abc")
    file.broken = "write"
    # `map` passes a StopIteration on, and the loop would just end.
    check(lambda: list(map(writer.write, [b"abc", b"abc"])))
    with pytest.raises(ValueError) as refused:
        writer.write(b"abc")
    assert str(refused.value) == BROKEN

    file.seek(0)
    for file.broken in ("tell", "write"):
        check(lambda: PcapWriter(file))
    file.broken = "flush"
    check(PcapWriter(file).flush)


def test_the_end_of_an_iterator_in_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class File(io.BytesIO):
        end = iter([None])

        def close(self) -> None:
            super().close()
            # Only once, because Python closes the file again when it frees it.
            if next(self.end, "over") is None:
                next(self.end)

    monkeypatch.setattr(io, "open", lambda *_: File())
    writer = PcapWriter(tmp_path / "capture.pcap")
    with pytest.raises(RuntimeError, match="^the file raised StopIteration$"):
        writer.close()
    assert writer.closed


@pytest.mark.parametrize("buffering", [0, -1])
def test_a_pipe(buffering: int) -> None:
    source, target = os.pipe()
    with open(target, "wb", buffering=buffering) as file:
        writer = PcapWriter(file, link_type=1)
        writer.write(b"abc", time_ns=1)
        writer.flush()
        with open(source, "rb") as pipe:
            packet = next(PcapReader(pipe))
            assert facts(packet) == (b"abc", 1, 1, 3)


@pytest.mark.parametrize("buffering", [0, -1])
def test_a_full_pipe_that_does_not_block(buffering: int) -> None:
    source, target = os.pipe()
    os.set_blocking(target, False)
    file = open(target, "wb", buffering=buffering)
    writer = PcapWriter(file)
    with pytest.raises(BlockingIOError) as caught:
        for _ in range(100):
            writer.write(bytes(60_000))
    assert caught.value.errno == errno.EAGAIN
    with pytest.raises(ValueError):
        writer.write(b"abc")
    writer.close()
    os.close(source)
    # Python's file still has bytes, if it has a buffer, and nobody reads them.
    with contextlib.suppress(OSError):
        file.close()


def test_threads_write_whole_packets(tmp_path: Path) -> None:
    path = tmp_path / "capture.pcap"
    threads, each = 8, 500

    def work(writer: PcapWriter, number: int) -> None:
        for count in range(each):
            data = struct.pack("BH", number, count) * (1 + 40 * count % 700)
            writer.write(data, time_ns=number * each + count)

    with PcapWriter(path) as writer:
        workers = [
            threading.Thread(target=work, args=(writer, number))
            for number in range(threads)
        ]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(60)
    with PcapReader(path) as reader:
        packets = list(reader)
    assert sorted(packet.time_ns or 0 for packet in packets) == list(range(8 * 500))
    for packet in packets:
        number, count = divmod(packet.time_ns or 0, each)
        assert packet == struct.pack("BH", number, count) * (1 + 40 * count % 700)


def test_a_thread_waits_for_its_turn() -> None:
    inside, go_on = threading.Event(), threading.Event()

    class Slow(io.BytesIO):
        def write(self, data: Any, /) -> int:
            if is_packet(data):
                inside.set()
                assert go_on.wait(20)
            return super().write(data)

    file = Slow()
    writer = PcapWriter(file, link_type=1)
    first = threading.Thread(target=lambda: writer.write(b"first", time_ns=1))
    first.start()
    assert inside.wait(20)
    second = threading.Thread(target=writer.close)
    second.start()
    second.join(0.3)
    assert second.is_alive() and not writer.closed and writer.link_type == 1
    go_on.set()
    first.join(20)
    second.join(20)
    assert writer.closed
    assert file.getvalue() == start() + entry(b"first", 1)


def test_a_thread_that_never_pauses_lets_others_in() -> None:
    writer = PcapWriter("/dev/null")
    stop = threading.Event()

    def busy() -> None:
        with contextlib.suppress(ValueError):  # The writer is closed.
            while not stop.is_set():
                writer.write(bytes(1514))

    # If one waits forever, only the test fails and Python can still end.
    threads = [threading.Thread(target=busy, daemon=True) for _ in range(2)]
    closer = threading.Thread(target=writer.close, daemon=True)
    try:
        for thread in threads:
            thread.start()
        time.sleep(0.1)
        closer.start()
        closer.join(10)
        assert writer.closed and not closer.is_alive()
    finally:
        stop.set()
        for thread in threads:
            thread.join(20)


def test_the_thread_that_waits_longest_is_next() -> None:
    def order() -> list[bytes]:
        inside, go_on = threading.Event(), threading.Event()

        class Slow(io.BytesIO):
            def write(self, data: Any, /) -> int:
                if is_packet(data):
                    inside.set()
                    assert go_on.wait(20)
                return super().write(data)

        file = Slow()
        writer = PcapWriter(file, link_type=1)
        threads = []
        for number in range(6):
            data = bytes([number])
            thread = threading.Thread(target=partial(writer.write, data, time_ns=1))
            threads.append(thread)
            thread.start()
            assert inside.wait(20)
            # Nothing shows from outside that a thread waits.
            time.sleep(0.05)
        go_on.set()
        for thread in threads:
            thread.join(20)
        return [bytes(packet) for packet in PcapReader(io.BytesIO(file.getvalue()))]

    # A machine that stalls can start two threads in another order.
    expected = [bytes([number]) for number in range(6)]
    assert any(order() == expected for _ in range(3))


def test_a_file_that_calls_its_writer_gets_an_error() -> None:
    errors: list[str] = []

    class Curious(io.BytesIO):
        def write(self, data: Any, /) -> int:
            if is_packet(data):
                for call in (partial(writer.write, b"x"), writer.flush, writer.close):
                    with pytest.raises(RuntimeError) as caught:
                        call()
                    errors.append(str(caught.value))
            return super().write(data)

    file = Curious()
    writer = PcapWriter(file, link_type=1)
    writer.write(b"abc", time_ns=1)
    assert errors == ["the writer is called again while it writes"] * 3
    writer.close()
    assert file.getvalue() == start() + entry(b"abc", 1)


# The handler closes the writer while the same thread waits for a full pipe.
INTERRUPTED = """
import os, signal
from pnet.pcap import PcapWriter

source, target = os.pipe()
writer = PcapWriter(open(target, "wb", buffering=0))

def handler(*_):
    try:
        writer.close()
    except RuntimeError as error:
        print(error)
        raise KeyboardInterrupt

signal.signal(signal.SIGALRM, handler)
signal.setitimer(signal.ITIMER_REAL, 0.5)
try:
    while True:
        writer.write(bytes(60_000))
except KeyboardInterrupt:
    print("interrupted")
writer.close()
print(writer.closed)
"""


def test_a_signal_handler_does_not_wait_for_its_own_thread() -> None:
    result = subprocess.run(
        [sys.executable, "-c", INTERRUPTED], capture_output=True, text=True, timeout=30
    )
    assert result.stdout.splitlines() == [
        "the writer is called again while it writes",
        "interrupted",
        "True",
    ], result.stderr


# The handler runs while its own thread waits for its turn, and another one behind it.
# The first thread sends the signal and then writes for some more time, or not.
WAITING = """
import io, signal, sys, threading, time
from pnet.pcap import PcapWriter

inside, packets = threading.Event(), []

class Slow(io.BytesIO):
    def write(self, data):
        if len(data) > 16 and data[:4] != bytes.fromhex("4d3cb2a1"):
            packets.append(bytes(data[16:]).decode())
            if len(packets) == 1:
                inside.set()
                time.sleep(0.4)
                signal.raise_signal(signal.SIGALRM)
                time.sleep(float(sys.argv[1]))
        return len(data)

def handler(*_):
    for step in sys.argv[2:]:
        if step == "write":
            writer.write(b"handler")
        else:
            behind.join()

writer = PcapWriter(Slow(), link_type=1)
first, behind = (
    threading.Thread(target=writer.write, args=(name,), daemon=True)
    for name in (b"first", b"behind")
)
signal.signal(signal.SIGALRM, handler)
first.start()
inside.wait()
threading.Timer(0.2, behind.start).start()
writer.write(b"second")
behind.join()
writer.close()
print(*packets)
"""


@pytest.mark.parametrize("more_time", ["0", "0.3"])
@pytest.mark.parametrize("steps", ["write", "join", "write join", "join write"])
def test_a_signal_handler_can_write_and_wait_for_other_threads(
    steps: str, more_time: str
) -> None:
    result = subprocess.run(
        [sys.executable, "-c", WAITING, more_time, *steps.split()],
        capture_output=True,
        text=True,
        timeout=30,
    )
    packets = result.stdout.split()
    handler = ["handler"] if "write" in steps else []
    expected = sorted(["first", "second", "behind", *handler])
    assert sorted(packets) == expected, result.stderr
    # The thread goes on after its handler.
    assert packets[0] == "first" and packets.index("second") > len(handler)
    if "join" in steps:
        assert packets[-1] == "second"


def test_a_signal_ends_the_wait_for_a_turn() -> None:
    inside, go_on = threading.Event(), threading.Event()

    class Slow(io.BytesIO):
        def write(self, data: Any, /) -> int:
            if is_packet(data):
                inside.set()
                assert go_on.wait(20)
            return super().write(data)

    writer = PcapWriter(Slow(), link_type=1)
    thread = threading.Thread(target=lambda: writer.write(b"first"))
    thread.start()
    assert inside.wait(20)
    main = threading.main_thread().ident
    assert main
    # Not Ctrl-C, because it does nothing in a process that started in the background.
    previous = signal.signal(signal.SIGUSR1, signal.default_int_handler)
    try:
        threading.Timer(0.3, signal.pthread_kill, (main, signal.SIGUSR1)).start()
        with pytest.raises(KeyboardInterrupt):
            writer.write(b"second")
    finally:
        signal.signal(signal.SIGUSR1, previous)
        go_on.set()
    thread.join(20)
    # The main thread is not in the queue any more, or this one would wait forever.
    thread = threading.Thread(target=lambda: writer.write(b"third"), daemon=True)
    thread.start()
    thread.join(20)
    assert not thread.is_alive()


def test_a_file_that_keeps_its_writer_is_freed() -> None:
    class Capture(io.BytesIO):
        writer: PcapWriter

    file = Capture()
    file.writer = PcapWriter(file)
    gone = weakref.ref(file)
    del file
    gc.collect()
    assert gone() is None
