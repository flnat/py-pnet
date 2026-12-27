---
id: 1
type: story
title: "Developers read captures, tunnels and DHCP"
parent: epic-remaining-packets
covers: ["E04-REQ-01", "E04-REQ-02", "E04-REQ-03", "E04-REQ-04", "E04-REQ-11"]
okrs: ["OKR-1"]
invariants: ["INV-1", "INV-4", "INV-6", "INV-7"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md"]
after: []
refined: true
hitl: false
risk: low
---

# Developers read captures, tunnels and DHCP

## Description

A developer parses and builds the 8 types with a fixed header: Linux and USB capture headers, VXLAN, flow control, DHCP and the ICMPv6 echo messages.

- **New types:** `ICMPv6EchoRequest`, `ICMPv6EchoReply`, `VXLAN`, `FlowControl`, `SLL`, `SLL2`, `USBPcap` and `DHCP`. They behave like the types of epic-core-packets.
- **Shared builder:** the size of the fixed header no longer has to be the minimum size that pnet reports.

## Requirements

- **E04-REQ-01 — Types:** `pnet.packet` shall provide the other 21 packet types and the aliases `IPv6HopByHop` and `IPv6Destination`, with a named Python constant for every pnet constant that belongs to them.
- **E04-REQ-02 — Whole header:** IF the bytes are shorter than the fixed header of the protocol, THEN `parse` shall raise `PacketError`, even where pnet accepts fewer bytes.
- **E04-REQ-03 — Computed lengths:** WHEN a developer omits a length, a count or a presence bit, the builder shall compute it.
- **E04-REQ-04 — ICMPv6 messages:** The ICMPv6 message classes shall fill in their type, and `with_checksum(source, destination)` shall return a copy that holds the correct checksum.
- **E04-REQ-11 — Reference:** The API reference shall list every added class and constant.

## Invariants & Boundaries

- Binding invariants: `INV-1` (no panics), `INV-4` (memory safety), `INV-6` (typed api), `INV-7` (unprivileged packets)
- Must not change: The behaviour of the 15 types from epic-core-packets.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E04-REQ-01 | Known samples of the 8 new types | Every field matches; built bytes equal the sample | Automated test |
| E04-REQ-01 | The same packets built with scapy | The same bytes | Automated test |
| E04-REQ-02 | Every size below the fixed header: 16 for SLL, 20 for SLL2, 236 for DHCP | `PacketError` names the size | Automated test |
| E04-REQ-03 | A USBPcap packet without lengths | `header_length` and `data_length` match its parts | Automated test |
| E04-REQ-04 | ICMPv6 echo messages with `with_checksum` | scapy computes the same checksum | Automated test |
| E04-REQ-11 | The API reference | It lists every public name | Automated test |
| INV-1, INV-4 | Random bytes into the 8 new types; overwrite the source buffer | A value or `PacketError`; fields stay the same | Property test |
| INV-6, INV-7 | A pushed change | Stub check and tests pass as a normal user | CI run |

Verify: Build a DHCP discover and an ICMPv6 echo request, compare them with scapy, and read the coverage report showing 23 of 36 types bound.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-remaining-packets/epic-remaining-packets.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-2, AD-4, AD-5, AD-11) and Consistency conventions
