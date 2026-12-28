# Raw IP channels

`pnet.transport` sends and receives the packets of one IP protocol, such as ICMP. The system adds the IP header, and you build the rest with the classes from `pnet.packet`.

You usually need root. On Linux, the capability `CAP_NET_RAW` is enough. Without the right, `open_channel` raises `PermissionError`.

## Ping a host

```python
import time

from pnet import transport
from pnet.packet import ICMPEchoReply, ICMPEchoRequest, ICMPType, IPProtocol


def receive_kind(channel, kind, timeout=2.0):
    """Wait for an ICMP message of this type, and skip all others."""
    deadline = time.monotonic() + timeout
    while (left := deadline - time.monotonic()) > 0:
        data, source = channel.receive(left)
        if data and data[0] == kind:
            return data, source
    raise TimeoutError


request = ICMPEchoRequest(identifier=7, sequence_number=1, payload=b"hello")

with transport.open_channel(IPProtocol.ICMP) as channel:
    channel.send(request, "127.0.0.1")
    data, source = receive_kind(channel, ICMPType.ECHO_REPLY)

reply = ICMPEchoReply.parse(data)
print(source, reply.identifier, reply.payload)  # 127.0.0.1 7 b'hello'
```

The loop is there because a channel gets **every** packet of its protocol that reaches the computer, also those for other programs. When you ping your own computer on Linux, that includes your own request. The deadline is there because each call of `receive` has its own timeout, so other packets would extend the wait. A real program should also compare the identifier.

For IPv6, use `ICMPv6EchoRequest`. The system fills in the checksum of ICMPv6:

```python
from pnet.packet import ICMPv6EchoReply, ICMPv6EchoRequest, ICMPv6Type

with transport.open_channel(IPProtocol.ICMPV6, version=6) as channel:
    channel.send(ICMPv6EchoRequest(identifier=7), "::1")
    data, source = receive_kind(channel, ICMPv6Type.ECHO_REPLY)

print(source, ICMPv6EchoReply.parse(data).identifier)  # ::1 7
```

For TCP and UDP, fill in the checksum yourself with [`with_checksum`](guide.md#checksums).

## Wait for packets

- `receive(timeout=2.0)` raises `TimeoutError` if nothing arrives in 2 seconds. `receive()` waits without a limit.
- Ctrl-C ends every wait.
- `for data, source in channel:` yields packets until another thread closes the channel.
- After `close`, or after the `with` statement, `send` and `receive` raise `ChannelClosedError`.
- `selectors` and `select` accept channels, so one thread can wait for several.

## Trace a route

Each router on the way takes 1 off the TTL of a packet. The one that reaches 0 drops the packet and tells the sender. A traceroute therefore sends one packet with a TTL of 1, one with 2, and so on.

`open_channel` takes a `ttl`, and `set_ttl` changes it later. The [traceroute script](examples.md#trace-the-route-to-a-host) uses two channels: one sends UDP packets, and the other receives the ICMP errors.

`ecn` and `set_ecn` work the same way, for the congestion notification.

## Send your own IPv4 header

With `whole_packets=True`, you send and receive IPv4 packets with their header:

```python
from pnet.packet import IPv4, IPv4Flags

packet = IPv4(
    source="127.0.0.1",
    destination="127.0.0.1",
    ttl=3,
    flags=IPv4Flags.DONT_FRAGMENT,
    next_level_protocol=IPProtocol.TEST1,
    payload=b"hello",
)

with transport.open_channel(IPProtocol.TEST1, whole_packets=True) as channel:
    channel.send(packet, "127.0.0.1")
    data, source = channel.receive(timeout=2.0)

received = IPv4.parse(data)
print(received.ttl, received.flags, received.payload)  # 3 2 b'hello'
```

The TTL and the ECN value come from the packet here, so `ttl`, `ecn`, `set_ttl` and `set_ecn` raise a `ValueError`. There is no such channel for IPv6.

The system treats some parts of the header in its own way:

- **Destination:** pass the address in the header to `send` too. If they differ, the header stays as it is. Linux then takes the route to the address that `send` gets, and macOS the one to the address in the header.
- **Checksum:** the system computes it again, so you can't send a wrong one.
- **Identification:** without the "don't fragment" flag, the system replaces a 0 with a number of its own.
- **Total length:** it is right unless you pass one yourself. Linux corrects a wrong one. macOS raises an `OSError` if it is larger than the packet.
- **Large packets:** Linux doesn't split a whole packet. One that is larger than the MTU of the network interface, often 1500 bytes, raises an `OSError`.

## Limits

- **macOS never delivers TCP or UDP** to a raw channel. You can send both.
- macOS sends no packet with more than 8192 bytes by default. The system setting is `net.inet.raw.maxdgram`.
- IPv6 addresses with a zone, such as `fe80::1%eth0`, raise a `ValueError`. pnet can't pass the zone on, so you can't reach link-local addresses.
