# Packets that pnet 0.35.0 misreads

Checked on 2026-12-27 with `pnet_packet` 0.35.0 alone, without any code of py-pnet. The packets come from scapy, except for the GRE source route, which is written by hand. Nothing here is reported to libpnet. The maintainer decides when that happens.

"Panic" for a length means that the arithmetic overflows. That needs overflow checks, which debug builds and py-pnet have.

## DNS

pnet reads the answers, authorities and additional records with the count of the questions. It expects every record name to be a 2-byte pointer. Operation codes above 3 and response codes above 5 are unreachable code.

| Message | What pnet returns | Bytes |
|---|---|---|
| 1 question, 3 answers | 1 answer, 1 authority, 1 additional record | `000181000001000300000000076578616d706c6503636f6d0000010001c00c000100010000003c0004c0000201c00c000100010000003c0004c0000202c00c000100010000003c0004c0000203` |
| Query with EDNS | No additional record; its bytes are in the payload | `000101000001000000000001076578616d706c6503636f6d000001000100002904d0000080000000` |
| mDNS answer without a question | No answer; its bytes are in the payload | `00008500000000010000000004686f7374056c6f63616c00000100010000003c0004c0000201` |
| Negative answer with an SOA record as authority | The SOA record as an answer | `000181830001000000010000026e6f076578616d706c6503636f6d0000010001c00f000600010000003c0021026e73c00f0561646d696ec00f0000000100000002000000030000000400000005` |
| Answer with an uncompressed name | Panic | `000181000001000100000000076578616d706c6503636f6d0000010001076578616d706c6503636f6d00000100010000003c0004c0000201` |
| NOTIFY, operation code 4 | Panic | `000125000001000000000000076578616d706c6503636f6d0000060001` |
| Response code 9, NOTAUTH | Panic | `000181090001000000000000076578616d706c6503636f6d0000010001` |

Queries without EDNS, 2 questions, and 1 question with 1 compressed answer work.

## Neighbour discovery

An option of 256 bytes or more makes pnet panic. Without overflow checks, it returns several wrong options. Seen with a redirect that has a redirected header option of 264 bytes.

## GRE

| Packet | What pnet returns | Bytes |
|---|---|---|
| Source route (RFC 1701, removed by RFC 2784) | Panic: "Source routed GRE packets not supported" | `400008000000000008000004c00002010000000044415441` |
| PPTP, version 1, with an acknowledgement number | The number is in the payload | `3081880b00040001000000030000000244415441` |

Checksum, key, sequence number and all their combinations work.

## Headers that are too short

Valid packets work. pnet accepts headers that are too short, and then panics when the missing field is read.

| Type | Fewest bytes that pnet accepts | Size of the header |
|---|---|---|
| `dhcp::Dhcp` | 34 | 236 |
| `sll::SLL` | 8 | 16 |
| `sll2::SLL2` | 12 | 20 |

`usbpcap::UsbPcap` has the right minimum, 27. If `header_length` is below 27, `header_payload` panics and `payload` starts inside the header.

## Other

- `ipv6::Fragment`: the payload is always empty. `get_fragment_offset` keeps a reserved bit, because its mask is 0xFFFC instead of 0xFFF8.
- `ipv6::Extension` and `ipv6::Routing`: the payload is the data of the header, so the bytes after the header are out of reach.
- `icmpv6::ndp`: the payload of every message is always empty.
- `pnet_sys`, which sets the options of a channel: `IP_TOS` is 1 on every Unix system. On macOS, 1 is `IP_OPTIONS`, and `IP_TOS` is 3. For IPv4 on macOS, pnet's `set_ecn` therefore never sets the ECN value. Tried on 2026-12-28 with option 1 on a UDP socket: macOS refuses `Ect0` and `CE` with `EINVAL`, and then pnet closes the socket. It takes `NotEct` and `Ect1` as IP options. py-pnet sets the option itself, with the number from `libc`.

The other findings about channels are in [channels-plan.md](../epic-datalink/channels-plan.md).
