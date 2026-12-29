"""`PcapReader` and `.pcapng` files, which the tests build byte by byte."""

import errno
import io
import itertools
import os
import queue
import struct
import subprocess
import sys
import threading
from fractions import Fraction
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from scapy.utils import RawPcapNgReader

from pnet.packet import PacketError
from pnet.pcap import CapturedPacket, LinkType, PcapReader, PcapWriter
from tests.captures.files import (
    Facts,
    Pieces,
    block,
    enhanced,
    facts,
    interface,
    option,
    read,
    section,
    simple,
)

WIRESHARK = Path(__file__).with_name("wireshark.pcapng")

# A file with everything that the reader treats in its own way, and its packets.
TIME = 1_700_000_000_123_456
SECOND = option(9, b"\x09") + option(2, b"eth0") + option(0, b"")
PARTS: list[tuple[bytes, Facts | None]] = [
    (section(options=option(4, b"a test") + option(0, b"")), None),
    (interface(), None),
    (enhanced(b"abcde", time=TIME), (b"abcde", TIME * 1000, 1, 5)),
    (interface(113, options=SECOND), None),
    (block(5, bytes(12)), None),
    (
        enhanced(b"xyz", interface=1, time=7, options=option(1, b"a comment")),
        (b"xyz", 7, 113, 3),
    ),
    (simple(b"simple"), (b"simple", None, 1, 6)),
    (section(">"), None),
    (interface(101, ">", limit=2), None),
    (simple(b"IP", ">", original_length=9), (b"IP", None, 101, 9)),
]
FILE = b"".join(part for part, _ in PARTS)
PACKETS = [packet for _, packet in PARTS if packet]


def old(data: bytes, order: str, interface: int, time: int, size: int) -> bytes:
    """A packet as programs wrote it before 2009. It also counts lost packets."""
    numbers = interface, 0xFFFF, time >> 32, time % 2**32, len(data), size
    return block(2, struct.pack(order + "HH4I", *numbers) + data, order)


def time_ns(time: int, resolution: int = 6, offset: int = 0) -> int:
    """The exact time, rounded down."""
    unit = Fraction(1, (2 if resolution & 0x80 else 10) ** (resolution & 0x7F))
    return (time * unit + offset) * 10**9 // 1


def packets(data: bytes) -> list[Facts]:
    return [facts(packet) for packet in PcapReader(io.BytesIO(data))]


@st.composite
def sections(draw: st.DrawFn) -> tuple[bytes, list[Facts]]:
    """A section with interfaces, packets and other blocks, and what is in it."""
    order = draw(st.sampled_from("<>"))
    parts = [section(order, draw(st.sampled_from([(1, 0), (1, 2)])))]
    described: list[tuple[int, int, int, int]] = []
    found: list[Facts] = []
    for _ in range(draw(st.integers(0, 12))):
        kind = draw(st.sampled_from([1, 2, 3, 6, 6, 4, 5, 10, 0xBAD, 0x8000_0001]))
        data = draw(st.binary(max_size=40))
        if kind == 1 or not described and kind in (2, 3, 6):
            link_type = draw(st.integers(0, 2**16 - 1))
            limit = draw(st.sampled_from([0, 10, 2**18, 2**32 - 1]))
            resolution = draw(st.sampled_from([None, 0, 3, 9, 12, 0x80, 0x94]))
            offset = draw(st.none() | st.integers(-(2**63), 2**63 - 1))
            options = option(2, data, order)
            if resolution is not None:
                options += option(9, bytes([resolution]), order)
            if offset is not None:
                options += option(14, struct.pack(order + "q", offset), order)
            if draw(st.booleans()):
                # Nothing after the end of the options counts.
                options += option(0, b"", order) + option(9, b"\x01", order)
            reserved = draw(st.integers(0, 2**16 - 1))
            parts.append(interface(link_type, order, limit, options, reserved))
            unit = 6 if resolution is None else resolution
            described.append((link_type, limit, unit, offset or 0))
        elif kind in (2, 6):
            number = draw(st.integers(0, len(described) - 1))
            time = draw(st.integers(0, 2**64 - 1))
            size = draw(st.integers(0, 2**32 - 1))
            link_type, _, resolution, offset = described[number]
            if kind == 2:
                parts.append(old(data, order, number, time, size))
            else:
                options = draw(st.sampled_from([b"", option(1, b"hello", order)]))
                parts.append(enhanced(data, order, number, time, size, options))
            when = time_ns(time, resolution, offset)
            found.append((data, when, link_type, size))
        elif kind == 3:
            link_type, limit, *_ = described[0]
            size = len(data)
            if limit and size >= limit:
                data = data[:limit]
                size = draw(st.integers(limit, 2**32 - 1))
            parts.append(simple(data, order, size))
            found.append((data, None, link_type, size))
        else:
            parts.append(block(kind, data, order))
    return b"".join(parts), found


@given(st.lists(sections(), min_size=1, max_size=3), st.lists(st.integers(1, 99)))
def test_every_section_gives_what_it_has(
    parts: list[tuple[bytes, list[Facts]]], sizes: list[int]
) -> None:
    data = b"".join(part for part, _ in parts)
    expected = [packet for _, found in parts for packet in found]
    assert packets(data) == expected
    assert [facts(p) for p in PcapReader(Pieces(data, [*sizes, 7]))] == expected


@pytest.mark.parametrize("resolution", range(256))
def test_every_resolution_is_exact(resolution: int) -> None:
    times = [0, 1, 999_999_999, 10**9, TIME, 2**63, 2**64 - 1]
    options = option(9, bytes([resolution]))
    data = section() + interface(options=options)
    data += b"".join(enhanced(b"", time=time) for time in times)
    expected = [time_ns(time, resolution) for time in times]
    assert [packet[1] for packet in packets(data)] == expected


@given(st.integers(0, 2**64 - 1), st.integers(0, 255), st.integers(-(2**63), 2**63 - 1))
def test_every_offset_is_exact(time: int, resolution: int, offset: int) -> None:
    options = option(14, struct.pack("<q", offset)) + option(9, bytes([resolution]))
    [packet] = packets(
        section() + interface(options=options) + enhanced(b"", time=time)
    )
    assert packet[1] == time_ns(time, resolution, offset)


def test_a_time_can_be_far_away() -> None:
    options = option(9, b"\x00") + option(14, struct.pack("<q", 2**63 - 1))
    data = section() + interface(options=options) + enhanced(b"", time=2**64 - 1)
    [packet] = PcapReader(io.BytesIO(data))
    assert packet.time_ns == (2**64 - 1 + 2**63 - 1) * 10**9

    # No .pcap file can hold it.
    writer = PcapWriter(io.BytesIO())
    with pytest.raises(ValueError, match="^time_ns must be from 0 to "):
        writer.write(packet)


def test_a_file_of_wireshark() -> None:
    """Made with `editcap`, with one of each link type and a cut packet."""
    with PcapReader(WIRESHARK) as reader:
        ours = [facts(packet) for packet in reader]
    theirs = []
    with RawPcapNgReader(str(WIRESHARK)) as scapy:
        for packet, info in scapy:
            time = ((info.tshigh << 32) + info.tslow) * 10**9 // info.tsresol
            theirs.append((packet, time, info.linktype, info.wirelen))
    assert ours == theirs
    second = 1_700_000_000
    assert [packet[1:] for packet in ours] == [
        (second * 10**9 + 123_456_000, LinkType.ETHERNET, 47),
        ((second + 1) * 10**9 + 123_456_789, LinkType.LINUX_SLL, 47),
        ((second + 2) * 10**9 + 1, LinkType.RAW, 31),
        ((second + 3) * 10**9, LinkType.ETHERNET, 54),
    ]
    assert [len(packet[0]) for packet in ours] == [47, 40, 31, 54]


@pytest.mark.parametrize(
    ("limit", "data", "original_length"),
    [(0, bytes(range(200)), 200), (100, bytes(100), 1514), (100, b"abc", 3)],
    ids=["no limit", "cut", "below the limit"],
)
def test_a_simple_packet_has_no_time(
    limit: int, data: bytes, original_length: int
) -> None:
    file = section() + interface(113, limit=limit) + interface(1, limit=7)
    file += simple(data, original_length=original_length)
    assert packets(file) == [(data, None, 113, original_length)]


def test_a_large_packet_comes_whole() -> None:
    large = os.urandom(3_000_000)
    file = section() + interface(limit=40) + enhanced(large) + enhanced(b"abc")
    assert [packet[0] for packet in packets(file)] == [large, b"abc"]


KNOWN = section() + interface() + enhanced(b"abc")
FOREIGN = section(version=(2, 0)) + block(1, b"\1") + enhanced(b"no")


@pytest.mark.parametrize("version", [(1, 1), (1, 3), (2, 0), (0, 0)])
def test_a_section_of_another_version_is_skipped(version: tuple[int, int]) -> None:
    # Its blocks can mean something else, so none of them is an error.
    foreign = section(">", version) + block(1, b"\1", ">") + enhanced(b"no", ">")
    foreign += block(6, b"", ">")
    abc = (b"abc", 0, 1, 3)
    assert packets(KNOWN + foreign + KNOWN) == [abc, abc]
    assert packets(foreign + KNOWN) == [abc]
    assert packets(KNOWN + foreign) == [abc]

    found, error = read(foreign)
    major, minor = version
    assert found == [] and isinstance(error, PacketError)
    assert str(error) == (
        f"the file has version {major}.{minor} of the format, "
        "py-pnet reads only 1.0 and 1.2"
    )


@pytest.mark.parametrize("before", [b"", KNOWN], ids=["first", "second"])
def test_a_skipped_section_can_be_cut_off(before: bytes) -> None:
    found, error = read(before + FOREIGN[:-1])
    assert len(found) == bool(before)
    place = "after packet 1" if before else "before the first packet"
    assert isinstance(error, EOFError)
    assert str(error) == f"the file ends inside a block {place}"


def test_a_section_of_another_version_can_be_shorter() -> None:
    # Only the start up to the version is the same in every version.
    short = block(0x0A0D0D0A, struct.pack("<IHH", 0x1A2B3C4D, 2, 0))
    assert len(short) == 20
    assert packets(short + KNOWN) == [(b"abc", 0, 1, 3)]


def test_an_empty_section_is_a_capture_without_packets() -> None:
    assert packets(section()) == packets(section() + interface()) == []


def test_a_section_has_only_its_own_interfaces() -> None:
    found, error = read(KNOWN + section(">") + enhanced(b"abc", ">"))
    assert len(found) == 1 and isinstance(error, PacketError)
    assert str(error) == (
        "the file is damaged: packet 2 is from interface 0, "
        "but its section describes 0 before it"
    )


def with_length(data: bytes, length: int, at: int = 4) -> bytes:
    return data[:at] + struct.pack("<I", length) + data[at + 4 :]


BLOCK = "a block after packet 1"


@pytest.mark.parametrize(
    ("broken", "whole", "message"),
    [
        (with_length(block(5, b""), 8), 0, f"{BLOCK} cannot have the length 8"),
        (with_length(block(5, b""), 0), 0, f"{BLOCK} cannot have the length 0"),
        (with_length(block(5, b"abcd"), 15), 0, f"{BLOCK} cannot have the length 15"),
        (block(1, bytes(4)), 0, f"{BLOCK} cannot have the length 16"),
        (block(2, bytes(16)), 0, f"{BLOCK} cannot have the length 28"),
        (block(3, b""), 0, f"{BLOCK} cannot have the length 12"),
        (block(6, bytes(16)), 0, f"{BLOCK} cannot have the length 28"),
        (with_length(section(), 16), 0, f"{BLOCK} cannot have the length 16"),
        (with_length(section(), 24), 0, f"{BLOCK} cannot have the length 24"),
        (
            with_length(section(version=(2, 0)), 16),
            0,
            f"{BLOCK} cannot have the length 16",
        ),
        (
            with_length(section(), 0, at=8),
            0,
            "a section after packet 1 has no valid byte order",
        ),
        (
            with_length(block(5, b""), 16, at=8),
            0,
            f"{BLOCK} starts with the length 12 and ends with 16",
        ),
        (
            # The packet itself is whole.
            with_length(enhanced(b"abcd"), 40, at=32),
            1,
            "a block after packet 2 starts with the length 36 and ends with 40",
        ),
        (
            with_length(enhanced(b"abcd"), 5, at=20),
            0,
            "packet 2 has 5 bytes, but its block has only 4 for it",
        ),
        (
            simple(b"abcd", original_length=5),
            0,
            "packet 2 has 5 bytes, but its block has only 4 for it",
        ),
        (
            with_length(enhanced(b"abcd"), 2**27 + 1, at=20),
            0,
            "packet 2 has 134217729 bytes, the limit is 134217728",
        ),
        (
            simple(b"abcd", original_length=2**32 - 1),
            0,
            "packet 2 has 4294967295 bytes, the limit is 134217728",
        ),
        (
            enhanced(b"abcd", interface=1),
            0,
            "packet 2 is from interface 1, but its section describes 1 before it",
        ),
        (
            old(b"abcd", "<", interface=65_535, time=0, size=4),
            0,
            "packet 2 is from interface 65535, but its section describes 1 before it",
        ),
        (
            interface(options=option(9, b"\6\6")),
            0,
            "option 9 of interface 1 is about time and cannot have 2 bytes",
        ),
        (
            interface(options=option(9, b"")),
            0,
            "option 9 of interface 1 is about time and cannot have 0 bytes",
        ),
        (
            interface(options=option(14, bytes(4))),
            0,
            "option 14 of interface 1 is about time and cannot have 4 bytes",
        ),
        (
            interface(options=option(9, b"\x09") + option(9, b"\x06")),
            0,
            "option 9 of interface 1 is about time and is there twice",
        ),
        (
            interface(
                options=option(14, bytes(8)) + option(2, b"a") + option(14, bytes(8))
            ),
            0,
            "option 14 of interface 1 is about time and is there twice",
        ),
        (
            interface(options=struct.pack("<HH", 2, 5) + b"eth0"),
            0,
            "option 2 of interface 1 has 5 bytes, but its block has only 4",
        ),
        (
            interface(options=struct.pack("<HH", 9, 1)),
            0,
            "option 9 of interface 1 has 1 bytes, but its block has only 0",
        ),
    ],
)
def test_a_broken_block_ends_the_file(broken: bytes, whole: int, message: str) -> None:
    reader = PcapReader(io.BytesIO(KNOWN + broken + KNOWN))
    for _ in range(1 + whole):
        next(reader)
    with pytest.raises(PacketError) as caught:
        next(reader)
    assert str(caught.value) == f"the file is damaged: {message}"
    assert list(reader) == []


def test_a_wrong_byte_order_at_the_start() -> None:
    with pytest.raises(PacketError) as caught:
        PcapReader(io.BytesIO(b"\x0a\x0d\x0d\x0a" + bytes(24)))
    message = "a section before the first packet has no valid byte order"
    assert str(caught.value) == f"the file is damaged: {message}"


@pytest.mark.parametrize("end", range(len(FILE)))
def test_a_file_that_is_cut_off_gives_its_whole_packets(end: int) -> None:
    ends = list(itertools.accumulate(len(part) for part, _ in PARTS))
    # A packet is whole before the rest of its block is there.
    whole = []
    for start, (_, packet) in zip([0, *ends], PARTS, strict=False):
        if packet:
            size = 12 if packet[1] is None else 28
            whole.append(start + size + len(packet[0]) <= end)
    count = sum(whole)
    found, error = read(FILE[:end])

    assert [facts(packet) for packet in found] == PACKETS[:count]
    if end in ends:
        assert error is None
        return
    assert isinstance(error, EOFError)
    place = f"after packet {count}" if count else "before the first packet"
    if end == 0:
        assert str(error) == "the file is empty"
    elif end < 16:
        assert str(error) == "the file ends inside its header"
    else:
        assert str(error) in (
            f"the file ends inside packet {count + 1}",
            f"the file ends inside a block {place}",
        )


def test_an_error_at_any_place_does_not_stop_the_reader() -> None:
    class Unreliable(io.RawIOBase):
        """Raises an error before each byte, once the reader is there."""

        rest, fails = io.BytesIO(FILE), False

        def read(self, size: int = -1, /) -> bytes:
            self.fails = not self.fails and self.rest.tell() >= 16
            if self.fails:
                raise BlockingIOError(errno.EAGAIN, "a test")
            return self.rest.read(1)

    reader, found, errors = PcapReader(Unreliable()), [], 0
    while True:
        try:
            found.append(facts(next(reader)))
        except BlockingIOError:
            errors += 1
        except StopIteration:
            break
    assert found == PACKETS
    assert errors == len(FILE) - 15


def test_a_packet_from_a_pipe_does_not_wait_for_the_next() -> None:
    source, target = os.pipe()
    arrived: queue.Queue[CapturedPacket | None] = queue.Queue()

    def follow() -> None:
        with open(source, "rb") as pipe:
            for packet in PcapReader(pipe):
                arrived.put(packet)
        arrived.put(None)

    # If the reader waits too long, only the thread hangs.
    threading.Thread(target=follow, daemon=True).start()
    for part, expected in PARTS:
        # Without the length at the end, because the packet is there before.
        os.write(target, part[:-4])
        if expected:
            packet = arrived.get(timeout=20)
            assert packet is not None and facts(packet) == expected
        os.write(target, part[-4:])
    os.close(target)
    assert arrived.get(timeout=20) is None


@given(st.binary(max_size=100), st.data())
def test_damaged_files_end_in_a_documented_error(
    junk: bytes, draw: st.DataObject
) -> None:
    read(section()[:12] + junk)
    read(section() + interface() + junk)
    changed = bytearray(FILE)
    for _ in range(draw.draw(st.integers(1, 4))):
        changed[draw.draw(st.integers(0, len(FILE) - 1))] = draw.draw(
            st.integers(0, 255)
        )
    read(bytes(changed))


# 10 million blocks without a packet. Python's own `BytesIO` runs no Python code, so
# only the reader itself can notice the signal.
SKIPS = """
import io, signal, struct, sys
from pnet.pcap import PcapReader

data = bytes.fromhex(sys.argv[1]) + struct.pack("<3I", 5, 12, 12) * 10_000_000
file = io.BytesIO(data)
signal.signal(signal.SIGALRM, signal.default_int_handler)
try:
    signal.setitimer(signal.ITIMER_REAL, 0.02)
    list(PcapReader(file))
except KeyboardInterrupt:
    print("interrupted", file.tell() < len(data))
"""


def test_ctrl_c_works_while_the_reader_skips_blocks() -> None:
    result = subprocess.run(
        [sys.executable, "-c", SKIPS, section().hex()],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.stdout == "interrupted True\n", result.stderr
