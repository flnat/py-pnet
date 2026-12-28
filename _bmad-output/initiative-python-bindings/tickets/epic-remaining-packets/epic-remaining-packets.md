---
type: epic
title: "Cover the remaining packet types"
parent: initiative-python-bindings
covers: ["CAP-1", "E04"]
okrs: ["OKR-1"]
invariants: ["INV-1", "INV-4", "INV-6", "INV-7"]
sources: [_bmad-output/initiative-python-bindings/initiative-python-bindings.md, _bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md]
companions: [_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md]
after: []
refined: true
status: done
risk: medium
---

# Cover the remaining packet types

## Description

Completes packet parity with ICMPv6 echo and neighbour discovery (8 types), IPv6 extension headers (3), DNS (3), DHCP, GRE, VXLAN, flow control, SLL, SLL2 and USBPcap.

## Outcome

A developer parses and builds the other 21 packet types.

## OKRs

| ID | Measure | Baseline | Passable | Good | Excellent | How Measured | Owning Stories |
|---|---|---|---|---|---|---|---|
| OKR-1 | Share of the 36 pnet packet types and 2 channel families usable from Python | 0 | 100% of both, every field readable and settable | Passable, plus every constant and checksum helper | Parity with a new pnet release within 30 days | Coverage test against an inventory of pnet's source; every CI run | S1, S2, S3, S4, S5 |

## Invariants

- **INV-1 — No panics:** IF input bytes, field values or payload sizes are invalid, THEN py-pnet shall raise a documented Python exception.
- **INV-4 — Memory safety:** py-pnet shall keep every packet object valid after its channel receives another packet or closes.
- **INV-6 — Typed API:** py-pnet shall ship a type stub for every public name.
- **INV-7 — Unprivileged packets:** py-pnet shall parse and build packets without elevated privileges.

## Requirements

- **E04-REQ-01 — Types:** `pnet.packet` shall provide the other 21 packet types and the aliases `IPv6HopByHop` and `IPv6Destination`, with a named Python constant for every pnet constant that belongs to them.
- **E04-REQ-02 — Whole header:** IF the bytes are shorter than the fixed header of the protocol, THEN `parse` shall raise `PacketError`, even where pnet accepts fewer bytes.
- **E04-REQ-03 — Computed lengths:** WHEN a developer omits a length, a count or a presence bit, the builder shall compute it.
- **E04-REQ-04 — ICMPv6 messages:** The ICMPv6 message classes shall fill in their type, and `with_checksum(source, destination)` shall return a copy that holds the correct checksum.
- **E04-REQ-05 — Next header:** WHEN a developer reads the `payload` of an IPv6 extension header, the packet shall return the bytes after that header.
- **E04-REQ-06 — Large options:** The neighbour discovery classes shall read and build options of up to 2,040 bytes and option lists without the 40-byte limit of IPv4 and TCP.
- **E04-REQ-07 — Optional GRE fields:** WHEN a GRE field is absent, the packet shall return `None`. WHEN a developer asks for a checksum, the builder shall compute it.
- **E04-REQ-08 — GRE source routes:** IF a GRE packet has a source route, THEN reading or building the fields after it shall raise `PacketError`.
- **E04-REQ-09 — DNS sections:** The DNS message shall return the questions, answers, authorities and additional records that its four counts announce, with compressed and uncompressed names.
- **E04-REQ-10 — DNS codes:** The DNS message shall return every operation code and response code as an `int`, including those that pnet does not know.
- **E04-REQ-11 — Reference:** The API reference shall list every added class and constant.

## Story Coverage Matrix

| Story | Chunky Vertical Slice | Requirements Covered | Binding Invariants | OKRs Moved |
|---|---|---|---|---|
| **S1** | Developers read captures, tunnels and DHCP | E04-REQ-01, E04-REQ-02, E04-REQ-03, E04-REQ-04, E04-REQ-11 | INV-1, INV-4, INV-6, INV-7 | OKR-1 |
| **S2** | Developers follow IPv6 extension headers | E04-REQ-01, E04-REQ-03, E04-REQ-05, E04-REQ-11 | INV-1, INV-4, INV-6, INV-7 | OKR-1 |
| **S3** | Developers use neighbour discovery | E04-REQ-01, E04-REQ-03, E04-REQ-04, E04-REQ-06, E04-REQ-11 | INV-1, INV-4, INV-6, INV-7 | OKR-1 |
| **S4** | Developers use GRE tunnels | E04-REQ-01, E04-REQ-03, E04-REQ-07, E04-REQ-08, E04-REQ-11 | INV-1, INV-4, INV-6, INV-7 | OKR-1 |
| **S5** | Developers read and build DNS messages | E04-REQ-01, E04-REQ-03, E04-REQ-09, E04-REQ-10, E04-REQ-11 | INV-1, INV-4, INV-6, INV-7 | OKR-1 |

## Done when

- The coverage test reports 36 of 36 packet types (OKR-1).
- Every added type has a round-trip test and a random-bytes test (INV-1).

## Boundaries

- Non-goal: protocols that pnet does not implement.
- Non-goal: GRE source routes (RFC 1701), which RFC 2784 removed, and the acknowledgement number of PPTP (GRE version 1).
- Non-goal: decoding DHCP options, IPv6 options and DNS record data. They stay `bytes`, as in pnet.

## References

- parent — _bmad-output/initiative-python-bindings/initiative-python-bindings.md, section Capabilities
- prd — _bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md, section Epic map
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, section Capability map

## Notes

- Result: 2026-12-27 — Done. 36 of 36 packet types are bound, with tests for each. What was learned is in [the retrospective](epic-remaining-packets-retrospective.md).
- Finding: 2026-12-27 — Valid packets from scapy went through pnet 0.35.0 alone. These fail:
  - DNS: pnet reads all four sections with the question count. An answer with 1 question and 3 records comes back as 1 answer, 1 authority and 1 additional record, without an error. Uncompressed record names, operation codes above 3 and response codes above 5 make it panic.
  - Neighbour discovery: an option of 256 bytes or more, such as in a redirect, breaks into several wrong options.
  - GRE: a source route makes it panic. The acknowledgement number of PPTP ends up in the payload.
  - DHCP and SLL: valid packets work. pnet accepts headers that are too short, and then panics.
- Decision: 2026-12-27 — py-pnet corrects the large options and the header sizes itself, as it does for the IPv4 payload. A GRE source route raises `PacketError`.
- Decision: 2026-12-27 — The maintainer chose that py-pnet reads DNS itself: it finds the names, section boundaries and codes, and pnet decodes the fixed fields. The alternatives were pnet's wrong sections, or no DNS.
- Decision: 2026-12-27 — The maintainer does not want bug reports at libpnet yet. `pnet-findings.md` in this folder keeps the samples for later.
- The independent review of epic-core-packets on 2026-12-27 found two limits in `src/packets/build.rs`:
  - `Draft` and `Recipe` hold a fixed header, one variable part and the payload. A DNS query has its name before its fixed fields, DHCP has three fixed-size vectors inside its header, and GRE and DNS have four or five separate variable parts. Setting one part would erase the others, and `minimum_packet_size()` is not the size of the fixed header.
  - `OptionsInput` pads to 4 bytes and stops at 40 bytes, as IPv4 and TCP do. Neighbour discovery options come in units of 8 bytes without that limit, so the unit and the limit belong to the option type.
- Decision: 2026-12-27 — `IPv6Fragment` has `fragment_offset` in units of 8 bytes and `more_fragments`, like `IPv4`, instead of pnet's combined field. pnet's own helper for the offset includes a reserved bit.
