"""Builds capture files byte by byte, without the code under test."""

import struct
from collections.abc import Iterable
from typing import NamedTuple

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
