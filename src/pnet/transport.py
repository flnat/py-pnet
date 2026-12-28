"""Send and receive raw IP packets of one protocol, such as ICMP.

>>> from pnet.packet import ICMPEchoReply, ICMPEchoRequest, IPProtocol
>>> with open_channel(IPProtocol.ICMP) as channel:
...     channel.send(ICMPEchoRequest(identifier=7), "192.0.2.1")
...     data, source = channel.receive(timeout=2.0)
>>> ICMPEchoReply.parse(data).identifier
7
"""

from pnet._constants import ECN
from pnet._core import TransportChannel
from pnet._core import open_transport_channel as open_channel
from pnet._errors import ChannelClosedError

__all__ = ["ECN", "ChannelClosedError", "TransportChannel", "open_channel"]
