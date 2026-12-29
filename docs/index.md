# py-pnet

Parse, build and edit network packets from typed Python, without root. py-pnet wraps [pnet](https://github.com/libpnet/libpnet), the Rust library for low-level networking.

!!! note "Beta"

    The features for 1.0 are complete, and the API should stay as it is. [Versions and support](versions.md) says what 1.0 promises. Channels for [raw IP packets](channels.md) and [Ethernet frames](recipes.md#capture-and-send-frames) need [root, or less than that on Linux](channels.md#root-and-permissions). Without it, you can use py-pnet with Python's own sockets, as the [ping script](examples.md#ping-a-host) does.

## Install

```sh
pip install py-pnet
```

There are wheels for Linux (glibc) and macOS, on x86_64 and arm64, for Python 3.12 and later, except its free-threaded builds. With a wheel, you don't need Rust.

The package is called `py-pnet`, and you import it as `pnet`. `pip install pnet` installs a different project.

## Your first packet

Build a UDP packet from the inside out:

```python
from pnet.packet import UDP, Ethernet, EtherType, IPProtocol, IPv4

source, destination = "192.0.2.1", "192.0.2.2"

udp = UDP(source=5000, destination=53, payload=b"hello")
ip = IPv4(
    source=source,
    destination=destination,
    next_level_protocol=IPProtocol.UDP,
    payload=udp.with_checksum(source, destination),
)
frame = Ethernet(
    source="02:00:00:00:00:01",
    destination="02:00:00:00:00:02",
    ethertype=EtherType.IPV4,
    payload=ip,
)
data = bytes(frame)
print(len(data))  # 47
```

Then read it back from the outside in:

```python
frame = Ethernet.parse(data)
ip = IPv4.parse(frame.payload)
udp = UDP.parse(ip.payload)

print(ip.source, udp.destination, udp.payload)  # 192.0.2.1 53 b'hello'
```

## Where to go next

- [Guide](guide.md): how parsing, building, editing, checksums and errors work.
- [Raw IP channels](channels.md): how to send and receive packets, for example to ping a host.
- [Capture files](captures.md): how to read and write the files of tcpdump and Wireshark.
- [Recipes](recipes.md): short answers, such as a TCP SYN with options or an ARP request.
- [Example scripts](examples.md): complete programs that read a capture, write one, ping a host and trace a route.
- [API reference](reference.md): every class, field and constant.
- [Versions and support](versions.md): what stays the same, and which systems are supported.

## Supported packet types

| Layer | Classes |
|---|---|
| Link | `Ethernet`, `VLAN`, `ARP`, `FlowControl` |
| Network | `IPv4`, `IPv4Option`, `IPv6` |
| IPv6 extension headers | `IPv6HopByHop`, `IPv6Destination`, `IPv6Routing`, `IPv6Fragment` |
| Transport | `TCP`, `TCPOption`, `UDP` |
| ICMP | `ICMP`, `ICMPEchoRequest`, `ICMPEchoReply`, `ICMPDestinationUnreachable`, `ICMPTimeExceeded` |
| ICMPv6 | `ICMPv6`, `ICMPv6EchoRequest`, `ICMPv6EchoReply` |
| Neighbour discovery | `ICMPv6RouterSolicit`, `ICMPv6RouterAdvert`, `ICMPv6NeighborSolicit`, `ICMPv6NeighborAdvert`, `ICMPv6Redirect`, `NDPOption` |
| Tunnels and services | `GRE`, `VXLAN`, `DHCP` |
| DNS | `DNS`, `DNSQuery`, `DNSResponse` |
| Capture headers | `SLL`, `SLL2`, `USBPcap` |

These are all 36 packet types of pnet 0.35.

`pnet.transport` sends and receives raw IP packets on Linux and macOS, for example to ping a host. `pnet.datalink` lists network interfaces, and sends and receives raw Ethernet frames. `pnet.pcap` reads and writes [capture files](captures.md).
