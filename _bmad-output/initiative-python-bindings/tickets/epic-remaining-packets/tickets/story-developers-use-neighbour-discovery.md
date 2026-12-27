---
id: 3
type: story
title: "Developers use neighbour discovery"
parent: epic-remaining-packets
covers: ["E04-REQ-01", "E04-REQ-03", "E04-REQ-04", "E04-REQ-06", "E04-REQ-11"]
okrs: ["OKR-1"]
invariants: ["INV-1", "INV-4", "INV-6", "INV-7"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md"]
after: [1]
refined: true
hitl: false
risk: medium
---

# Developers use neighbour discovery

## Description

A developer reads and builds router and neighbour messages and redirects, with their options.

- **New types:** `NDPOption`, `ICMPv6RouterSolicit`, `ICMPv6RouterAdvert`, `ICMPv6NeighborSolicit`, `ICMPv6NeighborAdvert` and `ICMPv6Redirect`.
- **Not from pnet:** py-pnet splits the options itself, because pnet breaks on options of 256 bytes or more.
- **Shared builder:** the unit and the limit of options belong to the option type.

## Requirements

- **E04-REQ-01 — Types:** `pnet.packet` shall provide the other 21 packet types and the aliases `IPv6HopByHop` and `IPv6Destination`, with a named Python constant for every pnet constant that belongs to them.
- **E04-REQ-03 — Computed lengths:** WHEN a developer omits a length, a count or a presence bit, the builder shall compute it.
- **E04-REQ-04 — ICMPv6 messages:** The ICMPv6 message classes shall fill in their type, and `with_checksum(source, destination)` shall return a copy that holds the correct checksum.
- **E04-REQ-06 — Large options:** The neighbour discovery classes shall read and build options of up to 2,040 bytes and option lists without the 40-byte limit of IPv4 and TCP.
- **E04-REQ-11 — Reference:** The API reference shall list every added class and constant.

## Invariants & Boundaries

- Binding invariants: `INV-1` (no panics), `INV-4` (memory safety), `INV-6` (typed api), `INV-7` (unprivileged packets)
- Must not change: The behaviour of the types that are already bound.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E04-REQ-01 | Known samples of the 6 types | Every field matches; built bytes equal the sample | Automated test |
| E04-REQ-01, E04-REQ-04 | All 5 messages with options, built with scapy | The same bytes and checksum | Automated test |
| E04-REQ-03 | Option data of 7 bytes | Zeros fill the option up to 16 bytes; `length` is 2 | Automated test |
| E04-REQ-06 | Options of 8, 248, 256, 264 and 2,040 bytes | The same data after building and parsing | Automated test |
| E04-REQ-06 | An option with length 0 | `PacketError` | Automated test |
| E04-REQ-11 | The API reference | It lists every public name | Automated test |
| INV-1, INV-4 | Random bytes into the new types; overwrite the source buffer | A value or `PacketError`; fields stay the same | Property test |
| INV-6, INV-7 | A pushed change | Stub check and tests pass as a normal user | CI run |

Verify: Build a neighbour solicitation with a link-layer address option, compare it with scapy, and parse a redirect with a 264-byte option; the coverage report shows 32 of 36 types.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-remaining-packets/epic-remaining-packets.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-2, AD-4, AD-5, AD-11) and Consistency conventions
