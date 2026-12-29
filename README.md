# py-pnet

Python bindings for [pnet](https://github.com/libpnet/libpnet), the Rust library for low-level networking. Parse, build and edit network packets from typed Python, without root.

**[Documentation](https://flnat.github.io/py-pnet/)**: guide, recipes, example scripts and API reference.

> **Beta.** The features for 1.0 are complete, and the API should stay as it is. [Versions and support](https://flnat.github.io/py-pnet/versions/) says what 1.0 promises.

## Install

```sh
pip install py-pnet
```

There are wheels for Linux (glibc) and macOS, on x86_64 and arm64, for Python 3.12 and later, except its free-threaded builds. With a wheel, you don't need Rust.

The package is called `py-pnet`, and you import it as `pnet`. `pip install pnet` installs a different project.

## Build a packet

Lengths are filled in for you, and so are checksums that need nothing outside the packet. TCP, UDP and ICMPv6 checksums also cover the IP addresses, so you pass those to `with_checksum`.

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
```

## Parse a packet

```python
frame = Ethernet.parse(data)
ip = IPv4.parse(frame.payload)
udp = UDP.parse(ip.payload)

print(ip.source, udp.destination, udp.payload)  # 192.0.2.1 53 b'hello'
```

`parse` checks only that there are enough bytes for the header. If there aren't, it raises `pnet.packet.PacketError`, which is a `ValueError`. It doesn't check versions, lengths or checksums.

## Edit a packet

Packets don't change. `replace` returns a new one. A parsed packet keeps the checksum it came with, so pass `None` to compute it again.

```python
closer = ip.replace(ttl=1, checksum=None)
print(closer.ttl)  # 1
```

## Supported packet types

- **Link:** Ethernet, VLAN, ARP and flow control
- **Network:** IPv4 and its options, IPv6 and its extension headers (options, routing, fragment)
- **Transport:** TCP and its options, UDP
- **ICMP:** generic, echo request, echo reply, destination unreachable and time exceeded
- **ICMPv6:** generic, echo request, echo reply and neighbour discovery with its options
- **Tunnels and services:** GRE, VXLAN, DHCP and DNS
- **Capture headers:** Linux cooked captures (SLL and SLL2) and USBPcap

These are all 36 packet types of pnet 0.35.

`pnet.transport` sends and receives raw IP packets on Linux and macOS, for example to ping a host. The [guide](https://flnat.github.io/py-pnet/channels/) shows how. `pnet.datalink` lists network interfaces, and sends and receives raw Ethernet frames. `pnet.pcap` reads and writes the [capture files](https://flnat.github.io/py-pnet/captures/) of tcpdump and Wireshark.

## License

MIT or Apache-2.0, at your option.
