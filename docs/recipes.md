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

```python
from pnet.packet import ICMPv6EchoRequest, IPProtocol, IPv6

source, destination = "2001:db8::1", "2001:db8::2"

echo = ICMPv6EchoRequest(identifier=7, sequence_number=1, payload=b"hello")
ping = IPv6(
    source=source,
    destination=destination,
    next_header=IPProtocol.ICMPV6,
    payload=echo.with_checksum(source, destination),
)

print(ping.payload_length)  # 13
```

## Find the link-layer address of an IPv6 host

IPv6 has no ARP. It asks with an ICMPv6 message to an address that is made from the last 3 bytes of the address in question. The hop limit has to be 255, or hosts ignore the message.

```python
from ipaddress import IPv6Address

from pnet.packet import (
    ICMPv6NeighborSolicit,
    IPProtocol,
    IPv6,
    MACAddress,
    NDPOption,
    NDPOptionType,
)

source, target = "2001:db8::1", IPv6Address("2001:db8::2")
group = IPv6Address(int(IPv6Address("ff02::1:ff00:0")) | int(target) & 0xFFFFFF)

question = ICMPv6NeighborSolicit(
    target_addr=target,
    options=[
        NDPOption(
            option_type=NDPOptionType.SOURCE_LL_ADDR,
            data=MACAddress("02:00:00:00:00:01"),
        )
    ],
)
packet = IPv6(
    source=source,
    destination=group,
    hop_limit=255,
    next_header=IPProtocol.ICMPV6,
    payload=question.with_checksum(source, group),
)

print(packet.destination, packet.payload_length)  # ff02::1:ff00:2 32
```

The host answers with an `ICMPv6NeighborAdvert`. Its address is in the option `NDPOptionType.TARGET_LL_ADDR`.

## Skip IPv6 extension headers

An IPv6 packet can have more headers before TCP or UDP. Each one names the next in `next_header`, so follow them until you reach a protocol that is not one of them.

```python
from pnet.packet import (
    UDP,
    IPProtocol,
    IPv6,
    IPv6Destination,
    IPv6Fragment,
    IPv6HopByHop,
    IPv6Routing,
)

Extension = IPv6HopByHop | IPv6Routing | IPv6Fragment | IPv6Destination
EXTENSIONS: dict[int, type[Extension]] = {
    IPProtocol.HOPOPT: IPv6HopByHop,
    IPProtocol.IPV6_ROUTE: IPv6Routing,
    IPProtocol.IPV6_FRAG: IPv6Fragment,
    IPProtocol.IPV6_OPTS: IPv6Destination,
}

packet = IPv6(
    source="2001:db8::1",
    destination="2001:db8::2",
    next_header=IPProtocol.HOPOPT,
    payload=IPv6HopByHop(
        next_header=IPProtocol.UDP,
        options=bytes([5, 2, 0, 0]),  # router alert
        payload=UDP(source=5000, destination=53),
    ),
)

protocol, payload = packet.next_header, packet.payload
while protocol in EXTENSIONS:
    header = EXTENSIONS[protocol].parse(payload)
    protocol, payload = header.next_header, header.payload

print(IPProtocol(protocol).name, UDP.parse(payload).destination)  # UDP 53
```

Only the first fragment of a packet has the start of TCP or UDP. In the others, `fragment_offset` is not 0.

## DHCP discover

Ask every DHCP server for an address. `DHCP` has the fixed fields. The options are plain bytes: four that say "DHCP options follow", then a number, a size and a value for each option.

```python
from pnet.packet import DHCP, UDP, DHCPOperation, IPProtocol, IPv4

discover = DHCP(
    op=DHCPOperation.REQUEST,
    xid=0x1234,
    flags=0x8000,
    chaddr="02:00:00:00:00:01",
    options=bytes.fromhex("63825363") + bytes([53, 1, 1]) + bytes([255]),
)

source, destination = "0.0.0.0", "255.255.255.255"
udp = UDP(source=68, destination=67, payload=discover)
packet = IPv4(
    source=source,
    destination=destination,
    next_level_protocol=IPProtocol.UDP,
    payload=udp.with_checksum(source, destination),
)

print(discover.hlen, len(discover), packet.total_length)  # 6 244 272
```

Option 53 is the kind of message, and 1 means discover. Option 255 ends the list.

## DNS question

Ask for the IPv4 address of a name. Send the packet to port 53 of a DNS server.

```python
from pnet.packet import DNS, UDP, DNSQuery, DNSType

question = DNS(
    id=0x1234,
    is_recursion_desirable=True,
    queries=[DNSQuery(qname="example.com", qtype=DNSType.A)],
)
udp = UDP(source=50000, destination=53, payload=question)

print(question.query_count, len(question), udp.length)  # 1 29 37
```

Characters outside ASCII are sent as UTF-8, which is right for mDNS. A DNS server on the internet needs the ASCII form instead, such as `xn--mller-kva.de` for `müller.de`. Otherwise it usually answers that the name doesn't exist.

## Read a DNS answer

`responses`, `authorities` and `additional` are tuples of records. `data` is in the format of the record type: 4 bytes for `A`, 16 for `AAAA`.

```python
from ipaddress import IPv4Address

from pnet.packet import DNS, DNSRetcode, DNSType

answer = DNS.parse(
    bytes.fromhex(
        "123481800001000200000000076578616d706c6503636f6d0000010001"
        "c00c000100010000003c0004c0000201c00c000100010000003c0004c0000202"
    )
)

if answer.rcode == DNSRetcode.NO_ERROR:
    records = [record for record in answer.responses if record.rtype == DNSType.A]
    print(records[0].name, records[0].ttl)  # example.com 60
    print([str(IPv4Address(record.data)) for record in records])  # ['192.0.2.1', '192.0.2.2']
```

Most answers write a name once and point to it afterwards. Records that you read have the whole name, so you can put them into another message.

Answers come from the network, so any of them can be malformed. Reading a section then raises a `PacketError`.

## GRE tunnel with a key

GRE puts one packet into another. The key, the sequence number and the checksum are optional, and `None` if the packet doesn't have them.

```python
from pnet.packet import GRE, EtherType, IPProtocol, IPv4

inner = IPv4(
    source="10.0.0.1",
    destination="10.0.0.2",
    next_level_protocol=IPProtocol.UDP,
)
outer = IPv4(
    source="192.0.2.1",
    destination="192.0.2.2",
    next_level_protocol=IPProtocol.GRE,
    payload=GRE(
        protocol_type=EtherType.IPV4,
        key=42,
        checksum_present=True,
        payload=inner,
    ),
)

tunnel = GRE.parse(outer.payload)
print(tunnel.key, tunnel.sequence)  # 42 None
print(IPv4.parse(tunnel.payload).destination)  # 10.0.0.2
```

## Look inside a VXLAN tunnel

VXLAN puts a whole Ethernet frame into a UDP packet to port 4789.

```python
from pnet.packet import UDP, VXLAN, Ethernet, EtherType

frame = Ethernet(
    source="02:00:00:00:00:01",
    destination="02:00:00:00:00:02",
    ethertype=EtherType.IPV4,
)
udp = UDP(source=50000, destination=4789, payload=VXLAN(vni=42, payload=frame))

if udp.destination == 4789:
    tunnel = VXLAN.parse(udp.payload)
    print(tunnel.vni, Ethernet.parse(tunnel.payload) == frame)  # 42 True
```

## Read a capture of all interfaces

On Linux, `tcpdump -i any` writes a "cooked" header instead of the Ethernet header. The [link type](captures.md#link-types) of the capture file tells you which class to use: `SLL` for 113 and `SLL2` for 276.

```python
from pnet.packet import SLL2, EtherType, IPv4, MACAddress

data = bytes.fromhex(
    "0800000000000003000100060200000000010000"
    "4500001400004000403ff6bcc0000201c0000202"
)

cooked = SLL2.parse(data)
print(cooked.interface_index)  # 3
print(MACAddress(cooked.link_layer_address))  # 02:00:00:00:00:01
if cooked.protocol_type == EtherType.IPV4:
    print(IPv4.parse(cooked.payload).source)  # 192.0.2.1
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

## Give a parsed packet a longer payload

A parsed packet keeps its lengths and checksums, so ask for new ones with `None`:

```python
from pnet.packet import UDP, IPProtocol, IPv4

captured = bytes(
    IPv4(
        source="192.0.2.1",
        destination="192.0.2.2",
        next_level_protocol=IPProtocol.UDP,
        payload=UDP(source=5000, destination=53, payload=b"hello"),
    )
)

ip = IPv4.parse(captured)
udp = UDP.parse(ip.payload).replace(payload=b"hello world", length=None)
longer = ip.replace(
    payload=udp.with_checksum(ip.source, ip.destination),
    total_length=None,
    checksum=None,
)

print(longer.total_length, UDP.parse(longer.payload).payload)  # 39 b'hello world'
```

Without `total_length=None`, the packet would still state its old length, and whoever reads it would miss the end of the new payload. So `replace` raises a `PacketError`:

```python
from pnet.packet import PacketError

try:
    ip.replace(payload=udp)
except PacketError as error:
    print(str(error).partition(":")[0])  # IPv4.payload must have at most 13 bytes to fit total_length
```

`IPv6` has `payload_length` instead of `total_length`, and no checksum. To send a wrong length on purpose, pass it: `ip.replace(payload=udp, total_length=33)`.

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

## List network interfaces

```python
from pnet import datalink

for interface in datalink.interfaces():
    if interface.is_loopback:
        print(interface.ips[0], interface.is_up)  # 127.0.0.1/8 True
```

`ips` holds `IPv4Interface` and `IPv6Interface` objects from Python's `ipaddress` module. `mac` is `None` for a loopback interface, and for every interface on a recent macOS, which hides the addresses. If you need your own address there, for example as the source of a frame, run `ifconfig en0` in a terminal, which still shows it after `ether`.

## Capture and send frames

This needs root, or less than that on Linux: see [Root and permissions](channels.md#root-and-permissions). A channel handles bytes, and you parse the layers that you need.

```py
from pnet import datalink
from pnet.packet import Ethernet, EtherType, IPv4

with datalink.open_channel("eth0") as channel:
    for data in channel:
        frame = Ethernet.parse(data)
        if frame.ethertype == EtherType.IPV4:
            packet = IPv4.parse(frame.payload)
            print(packet.source, "->", packet.destination)
```

The loop runs until you press Ctrl-C or another thread closes the channel. To wait for a single frame, use `channel.receive(timeout=2.0)`, which raises `TimeoutError` if none arrives. `channel.send(frame)` takes bytes or a packet that starts with its Ethernet header. [Capture files](captures.md#save-what-a-channel-receives) shows how to save the frames.

This script sends a frame to your own computer and captures it, on Linux and on macOS:

```py
from pnet import datalink
from pnet.packet import Ethernet, EtherType, IPProtocol, IPv4

loopback = next(i for i in datalink.interfaces() if i.is_loopback)
frame = Ethernet(
    source="00:00:00:00:00:00",
    destination="00:00:00:00:00:00",
    ethertype=EtherType.IPV4,
    payload=IPv4(
        source="127.0.0.1",
        destination="127.0.0.1",
        next_level_protocol=IPProtocol.TEST1,
        payload=b"hello",
    ),
)

with datalink.open_channel(loopback) as channel:
    channel.send(frame)
    # Frames of other programs can arrive first.
    while channel.receive(timeout=2.0) != bytes(frame):
        pass
print("captured")
```

The timeout counts for each frame. On a busy interface, also limit the whole wait, because the frame can get lost while others keep arriving.

Linux and macOS differ in a few points:

| | Linux | macOS |
|---|---|---|
| Name of the loopback interface | `lo` | `lo0` |
| Frames of other programs on it | Arrive twice: on their way out and on their way in | Arrive once |
| Frames that the channel sent itself | Don't arrive, except on their way in on `lo` | Arrive too |
| Frames for other computers that reach the interface | Arrive, because the channel switches it to promiscuous mode | Don't arrive |
| Sending on the loopback interface | Any frame | Only IPv4 packets. Others raise `NotImplementedError`. |
| The interface goes down | `receive` and `send` raise `OSError` | `send` raises `OSError`, `receive` keeps waiting |
| End of a timeout | On time | Up to 0.02 seconds late |

Frames of some interfaces have no Ethernet header: those of the loopback interface on macOS, and on both systems those of VPNs and tunnels that carry bare IP packets, such as WireGuard. `receive` adds a header with empty addresses, so that you can parse them like all others, and `send` removes it. These interfaces send only IP packets. On macOS, most of them send only IPv4, for example loopback and most `utun` interfaces. `send` raises `NotImplementedError` for all other frames.

py-pnet doesn't know interfaces of other types, such as PPP, InfiniBand, and GRE or SIT tunnels, and `open_channel` raises `NotImplementedError` for them. On Linux, you can still [receive one protocol](#tune-a-capture-on-linux) there.

## Tune a capture on Linux

These options of `open_channel` work only on Linux. macOS raises `NotImplementedError`.

Receive only one protocol, without the link header. This works on every kind of interface, but such a channel cannot send:

```py
from pnet import datalink
from pnet.packet import EtherType, IPv4

with datalink.open_channel("eth0", ethertype=EtherType.IPV4) as channel:
    for data in channel:
        packet = IPv4.parse(data)
        print(packet.source, "->", packet.destination)
```

Linux removes a VLAN tag before it looks at the protocol. This channel therefore also gets the packets of VLANs, and nothing shows which VLAN they come from.

Share the frames between several processes. Start this script more than once, and each connection stays with one of them:

```py
from pnet.datalink import Fanout, FanoutType, open_channel

fanout = Fanout(group_id=7, type=FanoutType.HASH, defrag=True)
with open_channel("eth0", fanout=fanout) as channel:
    for data in channel:
        print(len(data))
```

Capture without root, on a socket that you opened before you gave up root:

```py
import os
import socket

from pnet import datalink

with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as opened:
    # In this order, because only root may change its groups.
    os.setgroups([])
    os.setgid(1000)
    os.setuid(1000)
    with datalink.open_channel("eth0", socket_fd=opened.fileno()) as channel:
        print(channel.receive())
```

By default, a channel puts the interface into promiscuous mode, so that it also receives frames for other computers. `promiscuous=False` turns this off.
