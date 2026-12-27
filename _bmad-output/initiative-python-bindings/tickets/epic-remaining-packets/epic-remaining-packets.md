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
refined: false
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
| OKR-1 | Share of the 36 pnet packet types and 2 channel families usable from Python | 0 | 100% of both, every field readable and settable | Passable, plus every constant and checksum helper | Parity with a new pnet release within 30 days | Coverage test against an inventory of pnet's source; every CI run | Set at refinement |

## Invariants

- **INV-1 — No panics:** IF input bytes, field values or payload sizes are invalid, THEN py-pnet shall raise a documented Python exception.
- **INV-4 — Memory safety:** py-pnet shall keep every packet object valid after its channel receives another packet or closes.
- **INV-6 — Typed API:** py-pnet shall ship a type stub for every public name.
- **INV-7 — Unprivileged packets:** py-pnet shall parse and build packets without elevated privileges.

## Done when

- The coverage test reports 36 of 36 packet types (OKR-1).
- Every added type has a round-trip test and a random-bytes test (INV-1).

## Boundaries

- Non-goal: protocols that pnet does not implement.

## References

- parent — _bmad-output/initiative-python-bindings/initiative-python-bindings.md, section Capabilities
- prd — _bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md, section Epic map
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, section Capability map

## Notes

- Parked: random bytes made pnet panic on DNS, DHCP, GRE, SLL and USBPcap in release builds. Check whether valid packets are affected when the epic is refined.
- Start here: extend the shared builder before adding types that need it. The independent review of epic-core-packets on 2026-12-27 found two limits in `src/packets/build.rs`:
  - `Draft` and `Recipe` hold a fixed header, one variable part and the payload. A DNS query has its name before its fixed fields, DHCP has three fixed-size vectors inside its header, and GRE and DNS have four or five separate variable parts. Setting one part would erase the others, and `minimum_packet_size()` is not the size of the fixed header.
  - `OptionsInput` pads to 4 bytes and stops at 40 bytes, as IPv4 and TCP do. Neighbour discovery options come in units of 8 bytes without that limit, so the unit and the limit belong to the option type.
