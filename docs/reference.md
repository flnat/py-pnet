# API reference

Import packets, addresses and constants from `pnet.packet`, network interfaces and channels for Ethernet frames from `pnet.datalink`, and raw IP channels from `pnet.transport`.

Every packet class works the same way:

- **Build** a packet with its fields as keyword arguments. The signature under `__new__` shows them, and `= ...` marks the ones that you can leave out.
- `parse(data)` reads a packet from bytes. The packet keeps its own copy. It checks only that there are [enough bytes for the header](guide.md#what-parse-checks), and leaves out bytes after [the end of the packet](guide.md#where-a-packet-ends).
- `replace(...)` returns a copy with some fields changed. It takes the same arguments as building. Lengths and checksums that you passed or parsed stay as they are, unless you pass `None` to compute them again. New content that doesn't [fit such a length](guide.md#edit) raises a `PacketError`. For the checksum of `TCP`, `UDP` and the ICMPv6 classes, call `with_checksum` instead: `None` raises a `PacketError` unless the packet came from `with_checksum`.
- `bytes(packet)` and `len(packet)` give its bytes and their number.
- Packets of the same class with the same bytes are equal. They work in sets and as dictionary keys.
- `copy` and `pickle` [work for every packet](guide.md#copy-and-send-to-other-processes).

## Field names

The fields have the names that they have in pnet, with few exceptions, and they stay that way. So some packet types have different names for the same thing. These are the most important ones:

| Meaning | Names |
|---|---|
| Protocol of the payload | `IPv4.next_level_protocol`, `IPv6.next_header`, `Ethernet.ethertype`, `SLL.protocol`, `SLL2.protocol_type`, `GRE.protocol_type` |
| Number of routers that a packet may pass | `IPv4.ttl`, `IPv6.hop_limit` |
| Size | `IPv4.total_length` with the header, `IPv6.payload_length` without it, `UDP.length` with the header |
| Size of the header | `IPv4.header_length` and `TCP.data_offset` in units of 4 bytes, `IPv6Extension.hdr_ext_len` and `IPv6Routing.hdr_ext_len` in units of 8 bytes without the first 8 bytes, `USBPcap.header_length` in bytes |
| Priority and congestion | `IPv4.dscp` and `IPv4.ecn`, both together in `IPv6.traffic_class` |
| Number of a packet that was split | `IPv4.identification`, `IPv6Fragment.id` |
| Type and code of a message | `ICMP.icmp_type` and `ICMP.icmp_code`, `ICMPv6.icmpv6_type` and `ICMPv6.icmpv6_code` |
| Number that links an answer to its question | `ICMPEchoRequest.identifier`, `DNS.id`, `DHCP.xid` |
| Sequence number | `TCP.sequence`, `GRE.sequence`, `ICMPEchoRequest.sequence_number` |
| Type of an option | `IPv4Option.number`, `TCPOption.number`, `NDPOption.option_type` |
| Type of the hardware | `ARP.hardware_type`, `DHCP.htype`, `SLL.link_layer_address_type`, `SLL2.arphrd_type` |
| Size of a hardware address | `ARP.hw_addr_len`, `DHCP.hlen`, `SLL.link_layer_address_len`, `SLL2.link_layer_address_length` |

## Link layer

::: pnet.packet.Ethernet

::: pnet.packet.VLAN

::: pnet.packet.ARP

::: pnet.packet.FlowControl

## IP

::: pnet.packet.IPv4

::: pnet.packet.IPv4Option

::: pnet.packet.IPv6

## IPv6 extension headers

::: pnet.packet.IPv6Extension

::: pnet.packet.IPv6HopByHop

::: pnet.packet.IPv6Destination

::: pnet.packet.IPv6Routing

::: pnet.packet.IPv6Fragment

## Transport

::: pnet.packet.TCP

::: pnet.packet.TCPOption

::: pnet.packet.UDP

## ICMP

::: pnet.packet.ICMP

::: pnet.packet.ICMPEchoRequest

::: pnet.packet.ICMPEchoReply

::: pnet.packet.ICMPDestinationUnreachable

::: pnet.packet.ICMPTimeExceeded

::: pnet.packet.ICMPv6

::: pnet.packet.ICMPv6EchoRequest

::: pnet.packet.ICMPv6EchoReply

## Neighbour discovery

::: pnet.packet.ICMPv6RouterSolicit

::: pnet.packet.ICMPv6RouterAdvert

::: pnet.packet.ICMPv6NeighborSolicit

::: pnet.packet.ICMPv6NeighborAdvert

::: pnet.packet.ICMPv6Redirect

::: pnet.packet.NDPOption

## Tunnels and services

::: pnet.packet.GRE

::: pnet.packet.VXLAN

::: pnet.packet.DHCP

## DNS

::: pnet.packet.DNS

::: pnet.packet.DNSQuery

::: pnet.packet.DNSResponse

## Capture headers

::: pnet.packet.SLL

::: pnet.packet.SLL2

::: pnet.packet.USBPcap

## Addresses and errors

::: pnet.packet.MACAddress

::: pnet.packet.PacketError

## Network interfaces

::: pnet.datalink.interfaces

::: pnet.datalink.NetworkInterface

## Channels for Ethernet frames

::: pnet.datalink.open_channel

::: pnet.datalink.DatalinkChannel

::: pnet.datalink.Fanout

::: pnet.datalink.ChannelClosedError

## Raw IP channels

::: pnet.transport.open_channel

::: pnet.transport.TransportChannel

::: pnet.transport.ECN
    options:
      members: false
      show_source: true

::: pnet.transport.ChannelClosedError

## Constants

These are Python enums whose members are also plain integers, with the same values as in pnet. Open the source under each one to see its members.

A number that fits the field but has no name works too: `ICMPv6Type(143)` has the name `UNKNOWN_143`. That name is only for showing. A later version may give the number a real name, so programs should compare the number, with `==`. Looping over an enum, `len` and `in` consider only the numbers with a real name. A number that doesn't fit the field raises a `ValueError`.

The enums whose name ends in `Flags` can also be combined, such as `TCPFlags.SYN | TCPFlags.ACK`. They accept every number, and `in` is true for each. A number without a known flag, such as `TCPFlags(0x100)`, has the name `None`. Only the packet checks whether the number fits its field.

::: pnet.packet.EtherType
    options:
      members: false
      show_source: true

::: pnet.packet.ClassOfService
    options:
      members: false
      show_source: true

::: pnet.packet.ARPHardwareType
    options:
      members: false
      show_source: true

::: pnet.packet.ARPOperation
    options:
      members: false
      show_source: true

::: pnet.packet.FlowControlOpcode
    options:
      members: false
      show_source: true

::: pnet.packet.IPProtocol
    options:
      members: false
      show_source: true

::: pnet.packet.IPv4Flags
    options:
      members: false
      show_source: true

::: pnet.packet.IPv4OptionNumber
    options:
      members: false
      show_source: true

::: pnet.packet.TCPFlags
    options:
      members: false
      show_source: true

::: pnet.packet.TCPOptionNumber
    options:
      members: false
      show_source: true

::: pnet.packet.ICMPType
    options:
      members: false
      show_source: true

::: pnet.packet.ICMPEchoCode
    options:
      members: false
      show_source: true

::: pnet.packet.ICMPDestinationUnreachableCode
    options:
      members: false
      show_source: true

::: pnet.packet.ICMPTimeExceededCode
    options:
      members: false
      show_source: true

::: pnet.packet.ICMPv6Type
    options:
      members: false
      show_source: true

::: pnet.packet.ICMPv6EchoCode
    options:
      members: false
      show_source: true

::: pnet.packet.NDPCode
    options:
      members: false
      show_source: true

::: pnet.packet.NDPOptionType
    options:
      members: false
      show_source: true

::: pnet.packet.ICMPv6RouterAdvertFlags
    options:
      members: false
      show_source: true

::: pnet.packet.ICMPv6NeighborAdvertFlags
    options:
      members: false
      show_source: true

::: pnet.packet.DHCPOperation
    options:
      members: false
      show_source: true

::: pnet.packet.DHCPHardwareType
    options:
      members: false
      show_source: true

::: pnet.packet.DNSType
    options:
      members: false
      show_source: true

::: pnet.packet.DNSClass
    options:
      members: false
      show_source: true

::: pnet.packet.DNSOpcode
    options:
      members: false
      show_source: true

::: pnet.packet.DNSRetcode
    options:
      members: false
      show_source: true

::: pnet.datalink.FanoutType
    options:
      members: false
      show_source: true
