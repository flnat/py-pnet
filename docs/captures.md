# Capture files

`pnet.pcap` reads the `.pcap` files that tcpdump and Wireshark write. This needs no root.

## Read a file

```python
from pnet.packet import Ethernet
from pnet.pcap import PcapReader

with PcapReader("capture.pcap") as reader:
    for packet in reader:
        print(Ethernet.parse(packet).source)  # 02:00:00:00:00:01
```

A packet is the captured bytes, like a frame from a [channel](recipes.md#capture-and-send-frames). It also has three numbers from the file:

```python
print(packet.time_ns)  # 1700000000123456789
print(packet.link_type)  # 1
print(len(packet), packet.original_length)  # 60 98
```

| Field | Meaning |
|---|---|
| `time_ns` | [When the packet was captured](#times) |
| `link_type` | [What the bytes start with](#link-types) |
| `original_length` | Size on the network. It is larger than `len(packet)` if the capture kept only the start of the packet, as `tcpdump -s 60` does. |

The class of a packet is `CapturedPacket`, a subclass of `bytes`. The numbers belong only to the whole packet:

- A part of it, such as `packet[14:]`, is plain `bytes`. So is `bytes(packet)`.
- Two packets with the same bytes are equal, even if their times differ. A `set` keeps only one of them.

The reader goes through the file packet by packet, so the file can be larger than your memory. A packet stays valid after the reader is closed.

## Times

`time_ns` counts nanoseconds since 1970 in UTC, like Python's `time.time_ns()`. It is a whole number, so nothing gets lost. For a date, use `timedelta`. It is exact to the microsecond, and `datetime.fromtimestamp` is not always:

```python
from datetime import UTC, datetime, timedelta

if packet.time_ns is not None:
    age = timedelta(microseconds=packet.time_ns // 1000)
    print(datetime(1970, 1, 1, tzinfo=UTC) + age)  # 2023-11-14 22:13:20.123456+00:00
```

`time_ns` can be `None`, because some kinds of files have packets without a time. In a `.pcap` file, each one has a time.

## Link types

What a packet starts with depends on where it was captured. py-pnet doesn't choose a class for you, so look at `link_type`:

| `LinkType` | Number | Comes from | Class |
|---|---|---|---|
| `ETHERNET` | 1 | Ethernet, Wi-Fi in most cases, and `lo` on Linux | `Ethernet` |
| `LINUX_SLL` | 113 | `tcpdump -i any` on Linux, older versions | `SLL` |
| `LINUX_SLL2` | 276 | `tcpdump -i any` on Linux | `SLL2` |
| `RAW` | 101 | VPN and other tunnels | `IPv4` or `IPv6` |
| `IPV4`, `IPV6` | 228, 229 | the same, with only one IP version | `IPv4`, `IPv6` |
| `NULL` | 0 | `lo0` and VPN tunnels on macOS | none: skip 4 bytes, then `IPv4` or `IPv6` |
| `LOOP` | 108 | `lo0` on OpenBSD | the same as for `NULL` |
| `USBPCAP` | 249 | USBPcap on Windows | `USBPcap` |
| `IEEE802_11`, `IEEE802_11_RADIOTAP` | 105, 127 | Wi-Fi in monitor mode | none |

If the header doesn't say which IP version follows, the first 4 bits of the packet do:

```python
from pnet.packet import IPv4, IPv6
from pnet.pcap import CapturedPacket, LinkType


def network_packet(packet: CapturedPacket) -> IPv4 | IPv6 | None:
    """Return the IP packet in a capture of a tunnel or of `lo0`."""
    if packet.link_type in (LinkType.NULL, LinkType.LOOP):
        data = packet[4:]
    elif packet.link_type in (LinkType.RAW, LinkType.IPV4, LinkType.IPV6):
        data = packet[:]
    else:
        return None
    version = int.from_bytes(data[:1]) >> 4
    return IPv6.parse(data) if version == 6 else IPv4.parse(data)
```

The [example script](examples.md#read-a-capture-file) reads Ethernet, `SLL`, `SLL2` and raw IP. For any other link type, the [list of tcpdump.org](https://www.tcpdump.org/linktypes.html) says what the bytes start with. Skip that header with a slice, and parse the rest.

Some programs keep the checksum of each Ethernet frame. The last 4 bytes of the packet are then this checksum, and py-pnet leaves them there.

## Compressed files and pipes

`PcapReader` also takes a binary file that is already open. This reads a compressed capture without unpacking it first:

```python
import gzip

with gzip.open("capture.pcap.gz") as file:
    print(sum(1 for packet in PcapReader(file)))  # 1
```

This script shows packets while tcpdump captures them:

```py
import sys

from pnet.pcap import PcapReader

for packet in PcapReader(sys.stdin.buffer):
    print(packet.time_ns, packet.original_length)
```

Start it with `sudo tcpdump -U -w - | python watch.py`. Without `-U`, tcpdump holds packets back until it has a few thousand bytes.

- The reader starts where the file is, and reads ahead. So don't read from the file yourself while you use the reader.
- `close` and `with` close only a file that `PcapReader` opened from a path. A file that you opened stays open.
- On a non-blocking file, open the reader only when the first 24 bytes are there. Otherwise you get a `BlockingIOError`, and the bytes that had arrived are lost.

## Errors

If a program was stopped while it wrote the file, the last packet is often cut off. The reader then gives you every whole packet, and after that an `EOFError`:

```python
with PcapReader("cut-off.pcap") as reader:
    try:
        for packet in reader:
            print(len(packet))  # 60
    except EOFError as error:
        print(error)  # the file ends inside packet 2
```

| Error | Meaning |
|---|---|
| `EOFError` | The file ends inside a packet or its header. All packets before that are good. |
| `PacketError` | This is not a `.pcap` file of version 2.4, or it is damaged. |
| `ValueError` | The reader is closed. A loop over a closed [channel](channels.md) just ends, but a closed reader raises this error. |
| `RuntimeError` | Another thread is using the reader, or the file raised `StopIteration`, which a loop would take for the end. |
| `BlockingIOError` | A non-blocking file has no data yet. |

`PacketError` is a `ValueError`, but `EOFError` isn't. After `EOFError` and `PacketError`, the reader has no more packets. An error of the file itself, such as `BlockingIOError` or another `OSError`, reaches you unchanged. You can then call `next(reader)` again, and it goes on where it stopped. If your own file object returns something other than bytes, or more than it was asked for, you get a `TypeError` or `ValueError`, and the reader has no more packets.

py-pnet can't read `.pcapng` files yet, which Wireshark writes by default. Convert them with `editcap -F pcap in.pcapng out.pcap`, or choose the format when you save the file in Wireshark.
