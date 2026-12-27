---
type: epic
title: "Send and receive over raw transports"
parent: initiative-python-bindings
covers: ["CAP-3", "E03"]
okrs: ["OKR-1"]
invariants: ["INV-1", "INV-2", "INV-3", "INV-4", "INV-5", "INV-6"]
sources: [_bmad-output/initiative-python-bindings/initiative-python-bindings.md, _bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md]
companions: [_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md]
after: []
refined: false
risk: medium
---

# Send and receive over raw transports

## Description

Adds raw IP channels, so a script can ping a host without building an Ethernet frame.

## Outcome

A developer exchanges ICMP, ICMPv6, TCP, UDP or whole IPv4 packets without handling Ethernet.

## OKRs

| ID | Measure | Baseline | Passable | Good | Excellent | How Measured | Owning Stories |
|---|---|---|---|---|---|---|---|
| OKR-1 | Share of the 36 pnet packet types and 2 channel families usable from Python | 0 | 100% of both, every field readable and settable | Passable, plus every constant and checksum helper | Parity with a new pnet release within 30 days | Coverage test against an inventory of pnet's source; every CI run | Set at refinement |

## Invariants

- **INV-1 — No panics:** IF input bytes, field values or payload sizes are invalid, THEN py-pnet shall raise a documented Python exception.
- **INV-2 — Interpreter stays live:** py-pnet shall release the GIL during every blocking channel operation.
- **INV-3 — Interruptible waits:** IF the user presses Ctrl-C during a blocking receive on the main thread, THEN py-pnet shall raise `KeyboardInterrupt` within 1 second.
- **INV-4 — Memory safety:** py-pnet shall keep every packet object valid after its channel receives another packet or closes.
- **INV-5 — Permission errors:** IF the operating system denies raw network access, THEN py-pnet shall raise `PermissionError`.
- **INV-6 — Typed API:** py-pnet shall ship a type stub for every public name.

## Done when

- A script pings localhost and gets a typed reply, on Linux and on macOS.
- The coverage test reports the transport channel family as bound (OKR-1).
- A packet shorter than its header raises `PacketError` and does not end the program (INV-1).

## Boundaries

- Non-goal: layer 3 over IPv6. pnet has no such channel.

## References

- parent — _bmad-output/initiative-python-bindings/initiative-python-bindings.md, section Capabilities
- prd — _bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md, section Epic map
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, section Capability map

## Notes

- Parked: pnet closes the socket twice when setting TTL or ECN fails. Settle the handling when the epic is refined.
- Parked: pnet's IPv4 length correction on macOS looks wrong. Confirm it with a real packet when the epic is refined.
