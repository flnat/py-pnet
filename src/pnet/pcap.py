"""Read and write the capture files of tcpdump and Wireshark.

>>> with PcapReader("capture.pcap") as reader:
...     for packet in reader:
...         print(packet.time_ns, Ethernet.parse(packet).source)
1700000000123456789 02:00:00:00:00:01

>>> with open_channel("eth0") as channel, PcapWriter("new.pcap") as file:
...     for frame in channel:
...         file.write(frame)

A packet is the captured bytes, which you parse yourself. This page shows which
class fits: https://flnat.github.io/py-pnet/captures/#link-types
"""

from pnet._captures import CapturedPacket, LinkType
from pnet._core import PcapReader, PcapWriter

__all__ = [
    "CapturedPacket",
    "LinkType",
    "PcapReader",
    "PcapWriter",
]
