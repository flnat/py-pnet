"""Builds capture files byte by byte, without the code under test."""

import io
import struct
from collections.abc import Iterable
from typing import NamedTuple

from pnet.packet import PacketError
from pnet.pcap import CapturedPacket, PcapReader

MICROSECONDS = 0xA1B2C3D4
NANOSECONDS = 0xA1B23C4D


class Item(NamedTuple):
    """A packet as a file has it."""

    seconds: int
    fraction: int
    data: bytes
    original_length: int


def header(
    order: str = "<",
    magic: int = MICROSECONDS,
    link_type: int = 1,
    version: tuple[int, int] = (2, 4),
    limit: int = 65535,
) -> bytes:
    return struct.pack(order + "IHHiIII", magic, *version, 0, 0, limit, link_type)


def record(item: Item, order: str = "<") -> bytes:
    numbers = item.seconds, item.fraction, len(item.data), item.original_length
    return struct.pack(order + "4I", *numbers) + item.data


def pcap(
    items: Iterable[Item],
    order: str = "<",
    magic: int = MICROSECONDS,
    link_type: int = 1,
) -> bytes:
    parts = [header(order, magic, link_type), *(record(item, order) for item in items)]
    return b"".join(parts)


ITEMS = [
    Item(1_700_000_000, 123_456, bytes(range(60)), 60),
    Item(1_700_000_001, 0, b"", 1514),
    Item(1_700_000_001, 999_999, b"\x01" * 200, 200),
]
FILE = pcap(ITEMS)


def block(kind: int, body: bytes, order: str = "<") -> bytes:
    """A block of a `.pcapng` file. Its body gets zeros up to a multiple of 4."""
    body += bytes(-len(body) % 4)
    length = struct.pack(order + "I", len(body) + 12)
    return struct.pack(order + "I", kind) + length + body + length


def section(
    order: str = "<", version: tuple[int, int] = (1, 0), options: bytes = b""
) -> bytes:
    body = struct.pack(order + "IHHq", 0x1A2B3C4D, *version, -1)
    return block(0x0A0D0D0A, body + options, order)


def option(code: int, value: bytes, order: str = "<") -> bytes:
    return struct.pack(order + "HH", code, len(value)) + value + bytes(-len(value) % 4)


def interface(
    link_type: int = 1,
    order: str = "<",
    limit: int = 0,
    options: bytes = b"",
    reserved: int = 0,
) -> bytes:
    numbers = struct.pack(order + "HHI", link_type, reserved, limit)
    return block(1, numbers + options, order)


def enhanced(
    data: bytes,
    order: str = "<",
    interface: int = 0,
    time: int = 0,
    original_length: int | None = None,
    options: bytes = b"",
) -> bytes:
    size = len(data) if original_length is None else original_length
    numbers = interface, time >> 32, time % 2**32, len(data), size
    padding = bytes(-len(data) % 4)
    return block(
        6, struct.pack(order + "5I", *numbers) + data + padding + options, order
    )


def simple(data: bytes, order: str = "<", original_length: int | None = None) -> bytes:
    size = len(data) if original_length is None else original_length
    return block(3, struct.pack(order + "I", size) + data, order)


class Pieces:
    """A file that returns a few bytes at a time, as a slow network does."""

    def __init__(self, data: bytes, sizes: list[int]) -> None:
        self.rest = io.BytesIO(data)
        self.sizes = sizes

    def read(self, size: int = -1, /) -> bytes:
        self.sizes.append(self.sizes.pop(0))
        return self.rest.read(min(size, self.sizes[-1]))


type Facts = tuple[bytes, int | None, int, int]


def facts(packet: CapturedPacket) -> Facts:
    assert type(packet) is CapturedPacket
    return bytes(packet), packet.time_ns, packet.link_type, packet.original_length


def read(data: bytes) -> tuple[list[CapturedPacket], Exception | None]:
    """The packets of a file, and the error that ended it."""
    packets = []
    try:
        for packet in PcapReader(io.BytesIO(data)):
            packets.append(packet)
    except (PacketError, EOFError) as error:
        return packets, error
    return packets, None
