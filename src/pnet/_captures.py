"""What a capture file says about its packets."""

from collections.abc import Buffer
from operator import index
from typing import Self, SupportsBytes, final

from pnet._constants import Number


class LinkType(Number, bits=16):
    """What the bytes of a captured packet start with.

    The numbers are those of https://www.tcpdump.org/linktypes.html
    """

    NULL = 0
    ETHERNET = 1
    RAW = 101
    IEEE802_11 = 105
    LOOP = 108
    LINUX_SLL = 113
    IEEE802_11_RADIOTAP = 127
    IPV4 = 228
    IPV6 = 229
    USBPCAP = 249
    LINUX_SLL2 = 276


@final
class CapturedPacket(bytes):
    """The bytes of a captured packet, with its time and its size on the network.

    It works like any other `bytes`, so `Ethernet.parse(packet)` reads it. Two
    packets with the same bytes are equal, even if their times differ. A part of
    it, such as `packet[14:]`, is plain `bytes`.
    """

    _info: tuple[int | None, int, int]

    def __init_subclass__(cls, **_options: object) -> None:
        # Like the classes from Rust, which Python refuses with the same words.
        raise TypeError(
            "type 'pnet.pcap.CapturedPacket' is not an acceptable base type"
        )

    def __new__(
        cls,
        data: Buffer | SupportsBytes,
        /,
        *,
        time_ns: int | None,
        link_type: int,
        original_length: int | None = None,
    ) -> Self:
        # `bytes` would take a number as a size and fill the packet with zeros.
        if not isinstance(data, (Buffer, SupportsBytes)):
            raise TypeError(f"expected bytes or a packet, got {type(data).__name__}")
        packet = super().__new__(cls, data)
        size = len(packet)
        packet._info = (
            None if time_ns is None else int(index(time_ns)),
            _in_range("link_type", link_type, 0, 0xFFFF),
            size
            if original_length is None
            else _in_range("original_length", original_length, size, 0xFFFF_FFFF),
        )
        return packet

    @property
    def time_ns(self) -> int | None:
        """When the packet was captured, in nanoseconds since 1970 in UTC.

        `None` if nothing says when.
        """
        return self._info[0]

    @property
    def link_type(self) -> int:
        """What the bytes start with, such as `LinkType.ETHERNET`."""
        return self._info[1]

    @property
    def original_length(self) -> int:
        """Size of the packet on the network, in bytes.

        It is larger than `len(packet)` if the capture kept only the start.
        """
        return self._info[2]

    def __copy__(self) -> Self:
        return self

    def __deepcopy__(self, _memo: object) -> Self:
        return self

    def __reduce__(self) -> tuple[object, ...]:
        return _load_captured, (bytes(self), *self._info)

    def __repr__(self) -> str:
        time_ns, link_type, original_length = self._info
        return (
            f"CapturedPacket({super().__repr__()}, time_ns={time_ns}, "
            f"link_type={link_type}, original_length={original_length})"
        )


def _in_range(name: str, value: int, smallest: int, largest: int) -> int:
    number = int(index(value))
    if not smallest <= number <= largest:
        raise ValueError(f"{name} must be from {smallest} to {largest}, got {number}")
    return number


def _load_captured(
    data: bytes, time_ns: int | None, link_type: int, original_length: int
) -> CapturedPacket:
    """Create a captured packet from a pickle."""
    packet = CapturedPacket(data, time_ns=time_ns, link_type=link_type)
    # A file can state a size below that of the packet, but no caller can.
    original_length = _in_range("original_length", original_length, 0, 0xFFFF_FFFF)
    packet._info = (*packet._info[:2], original_length)
    return packet
