---
id: 2
type: story
title: "Developers follow IPv6 extension headers"
parent: epic-remaining-packets
covers: ["E04-REQ-01", "E04-REQ-03", "E04-REQ-05", "E04-REQ-11"]
okrs: ["OKR-1"]
invariants: ["INV-1", "INV-4", "INV-6", "INV-7"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md"]
after: [1]
refined: true
hitl: false
risk: medium
---

# Developers follow IPv6 extension headers

## Description

A developer reads hop-by-hop, destination, routing and fragment headers one after another until the transport layer, and builds them.

- **New types:** `IPv6Extension` with the other names `IPv6HopByHop` and `IPv6Destination`, `IPv6Routing` and `IPv6Fragment`.
- **Not in pnet:** each header has a `payload` with the bytes after it, so that a developer can go on to the next header.

## Requirements

- **E04-REQ-01 — Types:** `pnet.packet` shall provide the other 21 packet types and the aliases `IPv6HopByHop` and `IPv6Destination`, with a named Python constant for every pnet constant that belongs to them.
- **E04-REQ-03 — Computed lengths:** WHEN a developer omits a length, a count or a presence bit, the builder shall compute it.
- **E04-REQ-05 — Next header:** WHEN a developer reads the `payload` of an IPv6 extension header, the packet shall return the bytes after that header.
- **E04-REQ-11 — Reference:** The API reference shall list every added class and constant.

## Invariants & Boundaries

- Binding invariants: `INV-1` (no panics), `INV-4` (memory safety), `INV-6` (typed api), `INV-7` (unprivileged packets)
- Must not change: The behaviour of the types that are already bound.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E04-REQ-01 | Known samples of the 3 types | Every field matches; built bytes equal the sample | Automated test |
| E04-REQ-01 | A chain of all 4 headers before UDP, built with scapy | The same bytes | Automated test |
| E04-REQ-03 | Options of 0, 1, 6, 7, 14 and 15 bytes | Zeros fill the header up to 8 bytes; `hdr_ext_len` matches | Automated test |
| E04-REQ-05 | Read the chain from header to header | The last payload is the UDP data | Automated test |
| E04-REQ-11 | The API reference | It lists every public name | Automated test |
| INV-1, INV-4 | Random bytes into the new types; overwrite the source buffer | A value or `PacketError`; fields stay the same | Property test |
| INV-6, INV-7 | A pushed change | Stub check and tests pass as a normal user | CI run |

Verify: Walk from an IPv6 packet through a hop-by-hop and a fragment header to its UDP datagram; the coverage report shows 26 of 36 types.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-remaining-packets/epic-remaining-packets.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-2, AD-4, AD-5, AD-11) and Consistency conventions
