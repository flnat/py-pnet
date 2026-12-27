# Recipes

Each recipe works on its own. Copy it and change the addresses.

## TCP SYN with options

```python
from pnet.packet import TCP, TCPFlags, TCPOption, TCPOptionNumber

syn = TCP(
    source=50000,
    destination=443,
    sequence=1000,
    flags=TCPFlags.SYN,
    window=64240,
    options=[
        TCPOption(number=TCPOptionNumber.MSS, data=(1460).to_bytes(2)),
        TCPOption(number=TCPOptionNumber.SACK_PERMITTED),
        TCPOption(number=TCPOptionNumber.NOP),
        TCPOption(number=TCPOptionNumber.WSCALE, data=bytes([7])),
    ],
).with_checksum("192.0.2.1", "192.0.2.2")

print(syn.data_offset * 4)  # 32
```

`data_offset` is the header size in units of 4 bytes, so this header has 20 bytes of fields and 12 bytes of options.

## ARP request

Ask the whole network who has an address:

```python
from pnet.packet import ARP, ARPOperation, Ethernet, EtherType

request = Ethernet(
    source="02:00:00:00:00:01",
    destination="ff:ff:ff:ff:ff:ff",
    ethertype=EtherType.ARP,
    payload=ARP(
        operation=ARPOperation.REQUEST,
        sender_hw_addr="02:00:00:00:00:01",
        sender_proto_addr="192.0.2.1",
        target_hw_addr="00:00:00:00:00:00",
        target_proto_addr="192.0.2.2",
    ),
)

print(len(bytes(request)))  # 42
```

## VLAN tag

The tag goes between the Ethernet header and the packet. Its own `ethertype` says what follows.

```python
from pnet.packet import VLAN, ClassOfService, Ethernet, EtherType, IPProtocol, IPv4

ip = IPv4(
    source="192.0.2.1",
    destination="192.0.2.2",
    next_level_protocol=IPProtocol.UDP,
)
frame = Ethernet(
    source="02:00:00:00:00:01",
    destination="02:00:00:00:00:02",
    ethertype=EtherType.VLAN,
    payload=VLAN(
        vlan_identifier=42,
        priority_code_point=ClassOfService.VO,
        ethertype=EtherType.IPV4,
        payload=ip,
    ),
)

tag = VLAN.parse(frame.payload)
print(tag.vlan_identifier, IPv4.parse(tag.payload) == ip)  # 42 True
```

## IPv6 ping

There is no class for the ICMPv6 echo message yet, so its identifier and sequence number go at the start of the payload.

```python
import struct

from pnet.packet import ICMPv6, ICMPv6Type, IPProtocol, IPv6

source, destination = "2001:db8::1", "2001:db8::2"
identifier, sequence_number = 7, 1

echo = ICMPv6(
    icmpv6_type=ICMPv6Type.ECHO_REQUEST,
    payload=struct.pack("!HH", identifier, sequence_number) + b"hello",
)
ping = IPv6(
    source=source,
    destination=destination,
    next_header=IPProtocol.ICMPV6,
    payload=echo.with_checksum(source, destination),
)

print(ping.payload_length)  # 13
```

## Redirect a captured packet

Change where a packet goes. The UDP checksum covers the IP addresses, so both layers need a new one.

```python
from pnet.packet import UDP, IPProtocol, IPv4

captured = bytes(
    IPv4(
        source="192.0.2.1",
        destination="192.0.2.2",
        next_level_protocol=IPProtocol.UDP,
        payload=UDP(source=5000, destination=53, payload=b"hello").with_checksum(
            "192.0.2.1", "192.0.2.2"
        ),
    )
)

ip = IPv4.parse(captured)
udp = UDP.parse(ip.payload).replace(destination=5353)
redirected = ip.replace(
    destination="192.0.2.99",
    checksum=None,
    payload=udp.with_checksum(ip.source, "192.0.2.99"),
)

print(redirected.destination, redirected.checksum != ip.checksum)  # 192.0.2.99 True
```

`checksum=None` is needed because a parsed packet [keeps the checksum it came with](guide.md#edit).

## Verify a checksum

Compute it again and compare:

```python
from pnet.packet import UDP, IPProtocol, IPv4

source, destination = "192.0.2.1", "192.0.2.2"
udp = UDP(source=5000, destination=53, payload=b"hello")
ip = IPv4(
    source=source,
    destination=destination,
    next_level_protocol=IPProtocol.UDP,
    payload=udp.with_checksum(source, destination),
)


def is_valid(ip: IPv4) -> bool:
    udp = UDP.parse(ip.payload)
    return (
        ip.checksum == ip.replace(checksum=None).checksum
        and udp.checksum == udp.with_checksum(ip.source, ip.destination).checksum
    )


print(is_valid(ip))  # True
print(is_valid(ip.replace(checksum=0xBAD)))  # False
```

Two cases look wrong but are not. A UDP checksum of zero over IPv4 means that the sender didn't compute one. And a capture from the sending machine often has unfinished checksums, because the network card fills them in later.

## Find out which packet a router dropped

A router that drops a packet sends back an ICMP error with the start of that packet. This is how traceroute works.

```python
from pnet.packet import UDP, ICMPTimeExceeded, IPProtocol, IPv4

probe = IPv4(
    source="192.0.2.1",
    destination="198.51.100.7",
    ttl=1,
    next_level_protocol=IPProtocol.UDP,
    payload=UDP(source=50000, destination=33434),
)
answer = IPv4(
    source="192.0.2.254",
    destination="192.0.2.1",
    next_level_protocol=IPProtocol.ICMP,
    payload=ICMPTimeExceeded(payload=probe),
)

error = ICMPTimeExceeded.parse(answer.payload)
dropped = IPv4.parse(error.payload)
print(answer.source, "dropped", dropped.destination)  # 192.0.2.254 dropped 198.51.100.7
print(UDP.parse(dropped.payload).destination)  # 33434
```

Routers may send only the first 8 bytes after the IP header. That is enough for `UDP.parse`, but not for `TCP.parse`.
