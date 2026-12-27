---
id: 3
type: story
title: "Developers use every everyday packet type"
parent: epic-core-packets
covers: ["E01-REQ-24", "E01-REQ-25", "E01-REQ-26", "E01-REQ-27", "E01-REQ-28"]
okrs: ["OKR-1"]
invariants: ["INV-1", "INV-4", "INV-6", "INV-7"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md"]
after: [2]
refined: true
hitl: false
risk: medium
---

# Developers use every everyday packet type

## Description

A developer can work with all the packets behind everyday tasks, such as an ARP lookup or a ping.

- **New types:** VLAN, ARP, IPv6, UDP, ICMP with its 4 message types, and the ICMPv6 header. They behave exactly like the TCP types.
- **Checksums:** ICMP is filled in. UDP and ICMPv6 need the IP addresses, so they use `with_checksum`.
- **Coverage:** a list extracted from pnet's own source records every type, field, constant and checksum helper. A test compares py-pnet with the list, so nothing is missed by accident.

## Requirements

- **E01-REQ-24 — Everyday types:** `pnet.packet` shall provide Ethernet, VLAN, ARP, IPv4, IPv4 option, IPv6, TCP, TCP option, UDP, ICMP, ICMP echo request, ICMP echo reply, ICMP destination unreachable, ICMP time exceeded and ICMPv6.
- **E01-REQ-25 — ICMP checksum:** WHEN a developer omits the checksum of an ICMP packet, the builder shall compute the checksum.
- **E01-REQ-26 — UDP and ICMPv6 checksums:** WHEN a developer calls `with_checksum(source, destination)` on a UDP or ICMPv6 packet, the packet shall return a copy that holds the correct checksum.
- **E01-REQ-27 — Parity check (OKR-1):** IF a pnet packet type, field, constant or checksum helper is neither bound, nor pending with an epic, nor excluded with a reason, THEN the parity test shall fail.
- **E01-REQ-28 — Round trips (OKR-1):** IF an included packet type has no round-trip test, THEN the parity test shall fail.

## Invariants & Boundaries

- Binding invariants: `INV-1` (no panics), `INV-4` (memory safety), `INV-6` (typed api), `INV-7` (unprivileged packets)
- Must not change: The behaviour of the 5 types from the earlier stories.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E01-REQ-24 | Known samples of the 10 new types | Every field matches; built bytes equal the sample | Automated test |
| E01-REQ-25 | An ICMP echo request without a checksum | scapy computes the same checksum | Automated test |
| E01-REQ-26 | UDP and ICMPv6 with `with_checksum`, over IPv4 and IPv6 | scapy computes the same checksum | Automated test |
| E01-REQ-26 | An IPv4 address with an IPv6 address | `PacketError` | Negative test |
| E01-REQ-27, 28 | The parity test; then the same test with one binding or round-trip test removed | It passes and reports 15 of 36 types; then it fails and names the gap | Automated test |
| INV-1, INV-4 | Random bytes into the 10 new types; overwrite the source buffer | A value or `PacketError`; fields stay the same | Property test |
| INV-6, INV-7 | A pushed change | Stub check and tests pass as a normal user | CI run |

Verify: Build an ARP request and an ICMP echo request, parse them back, and read the coverage report showing 15 of 36 types bound.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-core-packets/epic-core-packets.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-2, AD-4, AD-5, AD-11) and Consistency conventions

## Notes

- Decision: 2026-12-27 — The hop limit defaults to 64, like the IPv4 TTL. The ICMP message classes fill in their own type number.
- Decision: 2026-12-27 — The other 21 types are marked as pending with epic-remaining-packets, and the channels with their epics.
- Story 2 extended packet!: each field declares its argument type and writer; implement the Build trait for defaults and computed fields; add with_checksum to the header for types whose checksum covers IP addresses.
