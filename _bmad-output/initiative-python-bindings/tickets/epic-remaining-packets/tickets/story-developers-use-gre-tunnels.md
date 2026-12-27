---
id: 4
type: story
title: "Developers use GRE tunnels"
parent: epic-remaining-packets
covers: ["E04-REQ-01", "E04-REQ-03", "E04-REQ-07", "E04-REQ-08", "E04-REQ-11"]
okrs: ["OKR-1"]
invariants: ["INV-1", "INV-4", "INV-6", "INV-7"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md"]
after: [1]
refined: true
hitl: false
risk: medium
---

# Developers use GRE tunnels

## Description

A developer reads and builds GRE packets, with or without checksum, key and sequence number. This adds packets with several optional parts to the shared builder.

- **New type:** `GRE`. Its flags and its optional fields always agree: passing a key sets `key_present`, and `key=None` removes the key.
- **Not supported:** source routes (RFC 1701), and the acknowledgement number of version 1 (PPTP).

## Requirements

- **E04-REQ-01 — Types:** `pnet.packet` shall provide the other 21 packet types and the aliases `IPv6HopByHop` and `IPv6Destination`, with a named Python constant for every pnet constant that belongs to them.
- **E04-REQ-03 — Computed lengths:** WHEN a developer omits a length, a count or a presence bit, the builder shall compute it.
- **E04-REQ-07 — Optional GRE fields:** WHEN a GRE field is absent, the packet shall return `None`. WHEN a developer asks for a checksum, the builder shall compute it.
- **E04-REQ-08 — GRE source routes:** IF a GRE packet has a source route, THEN reading or building the fields after it shall raise `PacketError`.
- **E04-REQ-11 — Reference:** The API reference shall list every added class and constant.

## Invariants & Boundaries

- Binding invariants: `INV-1` (no panics), `INV-4` (memory safety), `INV-6` (typed api), `INV-7` (unprivileged packets)
- Must not change: The behaviour of the types that are already bound.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E04-REQ-01 | Known samples with all fields and with none | Every field matches; built bytes equal the sample | Automated test |
| E04-REQ-01, E04-REQ-07 | All 8 combinations of checksum, key and sequence number, built with scapy | The same bytes; absent fields are `None` | Automated test |
| E04-REQ-03 | Change one combination into each other one with `replace` | Equal to a new packet | Automated test |
| E04-REQ-07 | A flag that contradicts its field | `PacketError` names the field | Automated test |
| E04-REQ-08 | A packet with a source route | Reading or changing `payload` raises `PacketError`; the bytes stay the same | Automated test |
| E04-REQ-11 | The API reference | It lists every public name | Automated test |
| INV-1, INV-4 | Random bytes into the new types; overwrite the source buffer | A value or `PacketError`; fields stay the same | Property test |
| INV-6, INV-7 | A pushed change | Stub check and tests pass as a normal user | CI run |

Verify: Build GRE packets with every combination of the three fields and compare them with scapy; the coverage report shows 33 of 36 types.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-remaining-packets/epic-remaining-packets.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-2, AD-4, AD-5, AD-11) and Consistency conventions
