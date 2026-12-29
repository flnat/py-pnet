"""`PcapReader`, with files that the tests build byte by byte."""

import errno
import gc
import gzip
import io
import os
import queue
import threading
import weakref
from collections.abc import Callable
from pathlib import Path
from typing import IO, Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from scapy.utils import RawPcapReader

from pnet.packet import Ethernet, EtherType, PacketError
from pnet.pcap import CapturedPacket, LinkType, PcapReader
from tests.captures.files import (
    FILE,
    ITEMS,
    MICROSECONDS,
    NANOSECONDS,
    Item,
    header,
    pcap,
    record,
)

UNIT = {MICROSECONDS: 1000, NANOSECONDS: 1}

numbers = st.integers(0, 2**32 - 1)
orders = st.sampled_from("<>")
magics = st.sampled_from([MICROSECONDS, NANOSECONDS])
items = st.lists(st.builds(Item, numbers, numbers, st.binary(max_size=300), numbers))


class Pieces:
    """A file that returns a few bytes at a time, as a slow network does."""

    def __init__(self, data: bytes, sizes: list[int]) -> None:
        self.rest = io.BytesIO(data)
        self.sizes = sizes

    def read(self, size: int = -1, /) -> bytes:
        self.sizes.append(self.sizes.pop(0))
        return self.rest.read(min(size, self.sizes[-1]))


def facts(packet: CapturedPacket) -> tuple[bytes, int | None, int, int]:
    assert type(packet) is CapturedPacket
    return bytes(packet), packet.time_ns, packet.link_type, packet.original_length


def expected(
    items: list[Item], magic: int = MICROSECONDS, link_type: int = 1
) -> list[tuple[bytes, int, int, int]]:
    return [
        (
            item.data,
            item.seconds * 10**9 + item.fraction * UNIT[magic],
            link_type,
            item.original_length,
        )
        for item in items
    ]


def read(data: bytes) -> tuple[list[CapturedPacket], Exception | None]:
    """The packets of a file, and the error that ended it."""
    packets = []
    try:
        for packet in PcapReader(io.BytesIO(data)):
            packets.append(packet)
    except (PacketError, EOFError) as error:
        return packets, error
    return packets, None


@given(items, orders, magics, st.integers(0, 2**16 - 1), st.lists(st.integers(1, 99)))
def test_every_variant_gives_what_the_file_has(
    items: list[Item], order: str, magic: int, link_type: int, sizes: list[int]
) -> None:
    data = pcap(items, order, magic, link_type)
    for file in (io.BytesIO(data), Pieces(data, [*sizes, 7])):
        packets = [facts(packet) for packet in PcapReader(file)]
        assert packets == expected(items, magic, link_type)


@given(items, orders, magics)
def test_scapy_reads_the_same(items: list[Item], order: str, magic: int) -> None:
    data = pcap(items, order, magic)
    theirs = [
        (packet, info.sec * 10**9 + info.usec * UNIT[magic], info.wirelen)
        for packet, info in RawPcapReader(io.BytesIO(data))
    ]
    ours = [
        (bytes(p), p.time_ns, p.original_length) for p in PcapReader(io.BytesIO(data))
    ]
    assert ours == theirs


def test_the_largest_time_is_exact() -> None:
    item = Item(2**32 - 1, 999_999_999, b"", 0)
    [packet] = PcapReader(io.BytesIO(pcap([item], magic=NANOSECONDS)))
    assert packet.time_ns == 4_294_967_295_999_999_999


def test_a_large_packet_comes_whole() -> None:
    large = Item(1, 2, os.urandom(3_000_000), 3_000_000)
    data = pcap([ITEMS[0], large, ITEMS[2]])
    packets = [facts(packet) for packet in PcapReader(io.BytesIO(data))]
    assert packets == expected([ITEMS[0], large, ITEMS[2]])


def test_a_packet_can_be_above_the_limit_of_the_file() -> None:
    data = header(limit=40) + record(ITEMS[0])
    assert [facts(packet) for packet in PcapReader(io.BytesIO(data))] == expected(
        ITEMS[:1]
    )


def test_a_fraction_can_have_more_than_a_second() -> None:
    [packet] = PcapReader(io.BytesIO(pcap([Item(7, 2_500_000, b"", 0)])))
    assert packet.time_ns == 9_500_000_000


@pytest.mark.parametrize("order", ["<", ">"])
def test_the_link_type_is_only_the_lower_half_of_its_field(order: str) -> None:
    # The upper half says that each packet ends with a checksum of 4 bytes.
    data = pcap(ITEMS[:1], order, link_type=0x2400_0071)
    [packet] = PcapReader(io.BytesIO(data))
    assert facts(packet) == expected(ITEMS, link_type=LinkType.LINUX_SLL)[0]


@pytest.mark.parametrize("bit", [*range(16, 26), 27])
def test_a_reserved_bit_of_the_link_type_is_an_error(bit: int) -> None:
    with pytest.raises(PacketError) as caught:
        PcapReader(io.BytesIO(header(link_type=1 << bit | 1)))
    message = "the file is damaged or of an unknown kind: its link type is "
    assert str(caught.value) == f"{message}{1 << bit | 1:#010x}"


def test_a_packet_parses_like_bytes_from_a_channel() -> None:
    frame = Ethernet(
        source="02:00:00:00:00:01",
        destination="02:00:00:00:00:02",
        ethertype=EtherType.IPV4,
        payload=b"hello",
    )
    data = pcap([Item(1, 0, bytes(frame), 19)])
    [packet] = PcapReader(io.BytesIO(data))
    assert Ethernet.parse(packet) == frame


@pytest.mark.parametrize("end", range(len(FILE)))
def test_a_file_that_is_cut_off_gives_its_whole_packets(end: int) -> None:
    sizes = [len(header()), *(len(record(item)) for item in ITEMS)]
    ends = [sum(sizes[: count + 1]) for count in range(len(sizes))]
    packets, error = read(FILE[:end])

    whole = sum(size <= end for size in ends[1:])
    assert [facts(packet) for packet in packets] == expected(ITEMS[:whole])
    if end in ends:
        assert error is None
        return
    assert isinstance(error, EOFError)
    if end == 0:
        assert str(error) == "the file is empty"
    elif end < ends[0]:
        assert str(error) == "the file ends inside its header"
    else:
        assert str(error) == f"the file ends inside packet {whole + 1}"


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (
            b"No. Time Source",
            "this is not a .pcap file, because it starts with the bytes 4e 6f 2e 20",
        ),
        (b"N", "this is not a .pcap file, because it starts with the bytes 4e"),
        (
            b"\x0a\x0d\x0d\x0a" + bytes(24),
            "py-pnet cannot read .pcapng files yet. Convert it with: "
            "editcap -F pcap in.pcapng out.pcap",
        ),
        (
            gzip.compress(FILE),
            "the file is compressed. Open it with gzip.open and pass the result",
        ),
        (
            header(version=(2, 3)),
            "the file has version 2.3 of the format, py-pnet reads only 2.4",
        ),
        (
            header(">", version=(3, 4)),
            "the file has version 3.4 of the format, py-pnet reads only 2.4",
        ),
    ],
    ids=["text", "one byte", "pcapng", "gzip", "2.3", "3.4"],
)
def test_other_files_are_refused(data: bytes, message: str) -> None:
    with pytest.raises(PacketError) as caught:
        PcapReader(io.BytesIO(data))
    assert str(caught.value) == message


def test_an_impossible_size_ends_the_file() -> None:
    size = 128 * 2**20 + 1
    broken = FILE + record(ITEMS[0])[:8] + size.to_bytes(4, "little") + bytes(100)
    reader = PcapReader(io.BytesIO(broken))
    assert [facts(next(reader)) for _ in ITEMS] == expected(ITEMS)
    with pytest.raises(PacketError) as caught:
        next(reader)
    assert str(caught.value) == (
        "the file is damaged: packet 4 has 134217729 bytes, the limit is 134217728"
    )
    assert list(reader) == []


@pytest.mark.parametrize("end", [len(FILE), len(FILE) - 1])
def test_nothing_follows_the_end(end: int) -> None:
    file = io.BytesIO(FILE[:end])
    reader = PcapReader(file)
    try:
        assert len(list(reader)) == len(ITEMS)
    except EOFError:
        assert end < len(FILE)
    # The file grows, as a capture does that is still running.
    position = file.tell()
    file.write(record(ITEMS[0]))
    file.seek(position)
    assert list(reader) == []


@given(st.binary(max_size=100), st.data())
def test_damaged_files_end_in_a_documented_error(
    junk: bytes, draw: st.DataObject
) -> None:
    read(junk)
    read(header() + junk)
    changed = bytearray(FILE)
    for _ in range(draw.draw(st.integers(1, 4))):
        changed[draw.draw(st.integers(0, len(FILE) - 1))] = draw.draw(
            st.integers(0, 255)
        )
    read(bytes(changed))


Open = Callable[[int], IO[bytes]]
opened = pytest.mark.parametrize(
    "open_pipe",
    [lambda fd: open(fd, "rb"), lambda fd: open(fd, "rb", buffering=0)],
    ids=["buffered", "raw"],
)


@opened
def test_a_packet_from_a_pipe_does_not_wait_for_the_next(open_pipe: Open) -> None:
    source, target = os.pipe()
    arrived: queue.Queue[CapturedPacket | None] = queue.Queue()

    def follow() -> None:
        with open_pipe(source) as pipe:
            for packet in PcapReader(pipe):
                arrived.put(packet)
        arrived.put(None)

    # If the reader waits too long, only the thread hangs.
    threading.Thread(target=follow, daemon=True).start()
    os.write(target, header())
    for item in ITEMS:
        data = record(item)
        os.write(target, data[:20])
        os.write(target, data[20:])
        packet = arrived.get(timeout=20)
        assert packet is not None and facts(packet) == expected([item])[0]
    os.close(target)
    assert arrived.get(timeout=20) is None


@opened
def test_a_file_without_data_is_not_at_its_end(open_pipe: Open) -> None:
    source, target = os.pipe()
    os.set_blocking(source, False)
    with open_pipe(source) as pipe:
        with pytest.raises(BlockingIOError):
            PcapReader(pipe)
        os.write(target, header() + record(ITEMS[0]) + record(ITEMS[1])[:10])
        reader = PcapReader(pipe)
        assert facts(next(reader)) == expected(ITEMS)[0]
        for _ in range(2):
            with pytest.raises(BlockingIOError) as caught:
                next(reader)
            assert caught.value.errno == errno.EAGAIN
        os.write(target, record(ITEMS[1])[10:])
        assert facts(next(reader)) == expected(ITEMS)[1]
        os.close(target)
        assert list(reader) == []


def spy_on_open(monkeypatch: pytest.MonkeyPatch) -> list[IO[bytes]]:
    """Collects the files that the reader opens."""
    files: list[Any] = []
    original = io.open

    def spy(*args: Any, **options: Any) -> Any:
        files.append(original(*args, **options))
        return files[-1]

    monkeypatch.setattr(io, "open", spy)
    return files


def test_a_path_is_opened_and_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "capture.pcap"
    path.write_bytes(FILE)
    files = spy_on_open(monkeypatch)
    for form in (path, str(path)):
        with PcapReader(form) as reader:
            assert [facts(packet) for packet in reader] == expected(ITEMS)
            assert not files[-1].closed
        assert files[-1].closed

    assert len(files) == 2


def test_a_path_to_another_file_is_closed_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "notes.txt"
    path.write_bytes(b"something else")
    files = spy_on_open(monkeypatch)
    with pytest.raises(PacketError):
        PcapReader(path)
    [file] = files
    assert file.closed


def test_an_open_file_stays_open() -> None:
    file = io.BytesIO(FILE)
    with PcapReader(file) as reader:
        next(reader)
    assert not file.closed


def test_a_closed_reader_raises() -> None:
    reader = PcapReader(io.BytesIO(FILE))
    packet = next(reader)
    assert not reader.closed
    reader.close()
    reader.close()
    assert reader.closed
    for _ in range(2):
        with pytest.raises(ValueError, match=r"^the reader is closed$"):
            next(reader)
    assert facts(packet) == expected(ITEMS)[0]


def test_compressed_files_work_through_gzip(tmp_path: Path) -> None:
    path = tmp_path / "capture.pcap.gz"
    path.write_bytes(gzip.compress(FILE))
    with gzip.open(path) as file:
        assert [facts(packet) for packet in PcapReader(file)] == expected(ITEMS)


def test_a_path_that_does_not_exist(tmp_path: Path) -> None:
    path = tmp_path / "missing.pcap"
    with pytest.raises(FileNotFoundError) as caught:
        PcapReader(path)
    assert caught.value.filename == str(path)


def test_an_error_of_the_file_passes_and_reading_goes_on() -> None:
    class Unreliable(Pieces):
        fails = False

        def read(self, size: int = -1, /) -> bytes:
            self.fails = not self.fails
            if self.fails:
                raise error
            return super().read(size)

    error = OSError(errno.EIO, "a test")
    file = Unreliable(FILE, [24, 30])
    with pytest.raises(OSError) as caught:
        PcapReader(file)
    assert caught.value is error

    reader, packets = PcapReader(file), []
    while True:
        try:
            packets.append(facts(next(reader)))
        except OSError as failure:
            assert failure is error
        except StopIteration:
            break
    assert packets == expected(ITEMS)


@pytest.mark.parametrize("encoding", ["utf-8", "latin-1"])
def test_text_files_are_refused(tmp_path: Path, encoding: str) -> None:
    path = tmp_path / "capture.pcap"
    path.write_bytes(FILE)
    with open(path, encoding=encoding) as file:
        with pytest.raises(TypeError) as caught:
            PcapReader(file)  # type: ignore[arg-type]
    message = 'the file is open as text. Open it with the mode "rb"'
    assert str(caught.value) == message


def test_the_contents_of_a_file_are_not_a_path() -> None:
    with pytest.raises(TypeError) as caught:
        PcapReader(FILE)  # type: ignore[arg-type]
    assert str(caught.value) == (
        "expected a path or an open binary file, got bytes. "
        "Put the contents of a file into io.BytesIO"
    )


@pytest.mark.parametrize("wrong", [bytearray(FILE), 3, None])
def test_only_paths_and_files_are_accepted(wrong: Any) -> None:
    with pytest.raises(TypeError) as caught:
        PcapReader(wrong)
    kind = type(wrong).__name__
    assert str(caught.value) == f"expected a path or an open binary file, got {kind}"


def test_a_file_must_return_at_most_what_was_asked_for() -> None:
    class Wrong:
        def __init__(self, answer: Any) -> None:
            self.answer = answer

        def read(self, size: int = -1, /) -> Any:
            return self.answer

    with pytest.raises(
        TypeError, match="^expected bytes from the file, got bytearray$"
    ):
        PcapReader(Wrong(bytearray(FILE)))
    message = "^the file returned 65537 bytes, but at most 65536 were asked for$"
    with pytest.raises(ValueError, match=message):
        PcapReader(Wrong(bytes(65_537)))


@pytest.mark.parametrize(
    ("answer", "error"),
    [(bytearray(9), TypeError), ("a", TypeError), (bytes(65_537), ValueError)],
    ids=["bytearray", "text", "too much"],
)
def test_a_wrong_answer_ends_the_file(answer: Any, error: type[Exception]) -> None:
    first = len(header()) + len(record(ITEMS[0]))

    class Wrong(io.BytesIO):
        answers = [FILE[:first], answer, FILE[first:]]

        def read1(self, size: int | None = -1, /) -> Any:
            return self.answers.pop(0)

    reader = PcapReader(Wrong())
    assert facts(next(reader)) == expected(ITEMS)[0]
    with pytest.raises(error):
        next(reader)
    # The bytes of the wrong answer are missing, so nothing after it is right.
    assert list(reader) == []


class Chunks:
    """A file that forgets that `next` can raise an error."""

    def __init__(self, *chunks: bytes) -> None:
        self.chunks = iter(chunks)

    def read(self, size: int = -1, /) -> bytes:
        return next(self.chunks)


class Chunks1(Chunks):
    read1 = Chunks.read


@pytest.mark.parametrize("kind", [Chunks, Chunks1])
def test_the_end_of_an_iterator_is_not_the_end_of_the_file(kind: type[Chunks]) -> None:
    reader = PcapReader(kind(FILE[:200], FILE[200:-1]))
    assert [facts(next(reader)) for _ in range(2)] == expected(ITEMS[:2])
    for _ in range(2):
        with pytest.raises(RuntimeError) as caught:
            next(reader)
        assert str(caught.value) == "the file raised StopIteration"
        assert isinstance(caught.value.__cause__, StopIteration)
    with pytest.raises(RuntimeError):
        PcapReader(kind())


def test_the_second_question_can_also_end_an_iterator() -> None:
    class File(io.BytesIO):
        def read(self, size: int | None = -1, /) -> bytes:
            return next(iter(()))

    # `read1` returns nothing at the end, so the reader asks `read`.
    with pytest.raises(RuntimeError, match="^the file raised StopIteration$"):
        list(PcapReader(File(FILE)))


def test_a_second_thread_gets_an_error_and_no_packet_is_lost() -> None:
    waiting, go_on = threading.Event(), threading.Event()

    class Slow(io.BytesIO):
        def read1(self, size: int | None = -1, /) -> bytes:
            if self.tell():
                waiting.set()
                assert go_on.wait(20)
            return super().read1(30)

    reader = PcapReader(Slow(FILE))
    packets: list[CapturedPacket] = []
    thread = threading.Thread(target=lambda: packets.extend(reader))
    thread.start()
    assert waiting.wait(20)
    in_use = "^the reader is in use, for example by another thread$"
    with pytest.raises(RuntimeError, match=in_use):
        next(reader)
    with pytest.raises(RuntimeError, match=in_use):
        reader.close()
    assert not reader.closed
    go_on.set()
    thread.join(20)
    assert [facts(packet) for packet in packets] == expected(ITEMS)


def test_threads_share_the_packets() -> None:
    items = [Item(number, 0, bytes(99), 99) for number in range(5000)]
    reader = PcapReader(io.BytesIO(pcap(items)))
    times: list[int | None] = []

    def take() -> None:
        while True:
            try:
                times.append(next(reader).time_ns)
            except RuntimeError:
                continue
            except StopIteration:
                return

    threads = [threading.Thread(target=take) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(20)
    assert sorted(time or 0 for time in times) == [n * 10**9 for n in range(5000)]


def test_a_file_that_keeps_its_reader_is_freed() -> None:
    class Capture(io.BytesIO):
        reader: PcapReader

    file = Capture(FILE)
    file.reader = PcapReader(file)
    gone = weakref.ref(file)
    del file
    gc.collect()
    assert gone() is None
