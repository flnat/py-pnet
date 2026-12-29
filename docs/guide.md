# Guide

Everything is in `pnet.packet`. Each class is one layer, and works the same way as the others.

## Parse

`parse` takes bytes and returns a packet. The next layer is in `payload`, and a field of the current layer tells you what it is.

```python
from pnet.packet import TCP, Ethernet, EtherType, IPProtocol, IPv4, TCPFlags

data = bytes.fromhex(
    "020000000002020000000001080045000028000040004006b6ce"
    "c0000201c0000202c35001bb00000001000000005002faf0c9c40000"
)

frame = Ethernet.parse(data)
if frame.ethertype == EtherType.IPV4:
    ip = IPv4.parse(frame.payload)
    if ip.next_level_protocol == IPProtocol.TCP:
        tcp = TCP.parse(ip.payload)
        print(ip.source, tcp.source)  # 192.0.2.1 50000
        print(ip.destination, tcp.destination)  # 192.0.2.2 443
```

IP addresses are the `IPv4Address` and `IPv6Address` types from Python's `ipaddress`. Link-layer addresses are `MACAddress`. Every other number is a plain `int`, so an unknown value is never an error. Use the enums to compare, or to get a name:

```python
print(IPProtocol(ip.next_level_protocol).name)  # TCP
print(tcp.flags == TCPFlags.SYN)  # True
print(bool(tcp.flags & TCPFlags.ACK))  # False
```

### What parse checks

`parse` checks only that there are enough bytes for the fixed part of the header. It does not check that the packet makes sense, so bytes of another protocol parse too:

```python
nonsense = IPv4.parse(bytes(20))
print(nonsense.version, nonsense.total_length)  # 0 0
```

Before you trust a packet from the network:

- Choose the class by the field of the layer before, as in the example above.
- Compare `version` with 4 or 6.
- Compare lengths with the bytes that you have. If a packet was cut off, `payload` is shorter than the header says, without an error:

```python
cut_off = IPv4.parse(frame.payload[:30])
print(cut_off.total_length, len(cut_off))  # 40 30
```

- Check the checksum if it matters to you. See [Verify a checksum](recipes.md#verify-a-checksum).

### Where a packet ends

Other bytes can follow a packet. Ethernet, for example, fills up a small frame until it has 60 bytes. If a packet states where it ends, `parse` leaves out what comes after that:

```python
answer = IPv4(
    source="192.0.2.2",
    destination="192.0.2.1",
    next_level_protocol=IPProtocol.TCP,
    payload=TCP(source=443, destination=50000, flags=TCPFlags.ACK),
)
small = frame.replace(payload=bytes(answer) + bytes(6))

print(len(small.payload), len(IPv4.parse(small.payload)))  # 46 40
print(IPv4.parse(small.payload) == answer)  # True
```

The bytes that are left out are still in the `payload` of the layer before. They aren't always padding: UDP options, for example, follow the datagram (RFC 9868). To see such bytes, start where the packet ends:

```python
packet = IPv4.parse(small.payload)
print(small.payload[len(packet):])  # b'\x00\x00\x00\x00\x00\x00'
```

For a datagram, that is `ip.payload[len(udp):]`.

| Type | Ends after |
|---|---|
| `ARP` | its addresses, by `hw_addr_len` and `proto_addr_len` |
| `IPv4` | `total_length` |
| `IPv6` | `payload_length`, which doesn't count the header |
| `UDP` | `length` |
| `IPv4Option` | `length`, or 1 byte if it has none |
| `TCPOption` | `length`, or 1 byte if it has none |
| `NDPOption` | `length`, in units of 8 bytes |
| `DNSQuery` | `qclass` |
| `DNSResponse` | `data_len`, which counts only `data` |
| `USBPcap` | `header_length` and `data_length` |

All other types keep every byte. What follows the packet is then part of `payload`, or of the last field with a variable size, such as `options` in `DHCP`.

`parse` also keeps every byte if the length can't be right:

- It is larger than the data, because the packet was cut off.
- It is 0 or ends inside the header. Large packets can have a length of 0 in a capture from the computer that sent them, because the network card splits them later. `payload` then has everything after the header. Other computers don't treat these bytes as payload: Linux, for example, drops an `IPv4` packet with a `total_length` of 0. For `IPv6`, 0 is right if `next_header` is `IPV6_NO_NXT`.

## Build

Call the class with keyword arguments. Only fields without a sensible default are required, and addresses can be text.

```python
ip = IPv4(
    source="192.0.2.1",
    destination="192.0.2.2",
    next_level_protocol=IPProtocol.TCP,
    payload=b"any bytes, or another packet",
)
print(ip.ttl, ip.header_length, ip.total_length)  # 64 5 48
```

Lengths are computed for you. You can still pass one, even a wrong one, to test how other software handles it.

`bytes(ip)` gives the bytes to send or store.

## Edit

Packets never change. `replace` returns a copy with some fields changed, and computes lengths and checksums again:

```python
closer = ip.replace(ttl=1)
print(ip.ttl, closer.ttl)  # 64 1
print(ip.checksum == closer.checksum)  # False
```

!!! warning "Parsed packets keep their lengths and checksums"

    A packet that you parsed has the lengths and checksums that were in the bytes, and `replace` keeps them. The same is true for one that you passed yourself. Pass `None` to compute it again, except for the checksum of `TCP`, `UDP` and the ICMPv6 classes: call [`with_checksum`](#checksums) for that one. `None` raises a `PacketError` there, because the packet doesn't know the IP addresses.

```python
parsed = IPv4.parse(bytes(ip))

stale = parsed.replace(ttl=1)
print(stale.checksum == closer.checksum)  # False

fresh = parsed.replace(ttl=1, checksum=None)
print(fresh.checksum == closer.checksum)  # True
```

If the size changes too, compute the length as well: `total_length=None` for `IPv4`, `payload_length=None` for `IPv6` and `length=None` for `UDP`. `DNS` has a count for each section, such as `response_count` for `responses`.

A packet that was cut off inside its header takes no new payload, because the payload would be read as the rest of the header. `replace` raises a `PacketError` unless you complete the header in the same call.

## Checksums

| Class | Checksum |
|---|---|
| `IPv4`, `ICMP` and the `ICMP...` classes | Computed when you build the packet |
| `GRE` | Optional. Computed when you pass `checksum_present=True` |
| `TCP`, `UDP`, `ICMPv6` and the `ICMPv6...` classes | Zero until you call `with_checksum(source, destination)` |
| All others | None. The network card adds the one for Ethernet |

TCP, UDP and ICMPv6 checksums also cover the IP addresses, which are in another layer. That is why you pass them in:

```python
tcp = TCP(source=50000, destination=443, flags=TCPFlags.SYN)
print(tcp.checksum)  # 0

tcp = tcp.with_checksum("192.0.2.1", "192.0.2.2")
print(tcp.checksum != 0)  # True
```

The copy remembers the addresses, so a later `replace` on it updates the checksum. `checksum=None` works on it too.

## Errors

`PacketError` is a `ValueError`. You get it when:

- `parse` gets too few bytes for the header. [Other mistakes in the bytes](#what-parse-checks) don't raise it.
- you read a field that pnet can't decode. `parse` doesn't look at the fields, so this happens later.
- a value doesn't fit its field when you build or edit a packet.

```python
from pnet.packet import PacketError

try:
    IPv4.parse(b"too short")
except PacketError as error:
    print(error)  # IPv4 needs at least 20 bytes, got 9

try:
    ip.replace(ttl=300)
except PacketError as error:
    print(error)  # IPv4.ttl must be between 0 and 255
```

A missing argument, a misspelled one or one of the wrong type is a `TypeError`, as in any Python call. Type checkers find those before you run the code.
