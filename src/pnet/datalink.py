"""List network interfaces, and send and receive whole frames on them.

>>> for interface in interfaces():
...     print(interface.name, *interface.ips)
lo 127.0.0.1/8 ::1/128
eth0 192.0.2.7/24

A channel needs root, or less than that on Linux. This page shows how to get the
right: https://flnat.github.io/py-pnet/channels/#root-and-permissions

It handles bytes, which you parse yourself.

>>> with open_channel("eth0") as channel:
...     channel.send(frame)
...     answer = Ethernet.parse(channel.receive(timeout=2.0))
"""

from pnet._constants import FanoutType
from pnet._core import DatalinkChannel, Fanout, NetworkInterface, interfaces
from pnet._core import open_datalink_channel as open_channel
from pnet._errors import ChannelClosedError

__all__ = [
    "ChannelClosedError",
    "DatalinkChannel",
    "Fanout",
    "FanoutType",
    "NetworkInterface",
    "interfaces",
    "open_channel",
]
