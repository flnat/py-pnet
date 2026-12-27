---
type: epic
title: "Capture and send on an interface"
parent: initiative-python-bindings
covers: ["CAP-2", "E02"]
okrs: ["OKR-1"]
invariants: ["INV-1", "INV-2", "INV-3", "INV-4", "INV-5", "INV-6"]
sources: [_bmad-output/initiative-python-bindings/initiative-python-bindings.md, _bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md]
companions: [_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md]
after: []
refined: false
risk: high
---

# Capture and send on an interface

## Description

Adds interface listing and datalink channels. It also builds the wait loop that every channel uses, and ends with the pre-release on PyPI.

## Outcome

A developer lists interfaces, then receives and sends frames through a context-managed, iterable channel.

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

- A script captures a frame that it sent, on Linux and on macOS, using the pre-release installed from PyPI.
- The coverage test reports the datalink channel family as bound (OKR-1).
- A blocked receive ends within 1 second of Ctrl-C (INV-3), and other threads keep running (INV-2).

## Boundaries

- Non-goal: transport channels, owned by epic-transport.
- Non-goal: the `pcap` and `netmap` backends.

## References

- parent — _bmad-output/initiative-python-bindings/initiative-python-bindings.md, section Capabilities
- prd — _bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md, section Epic map
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, section Capability map

## Notes

- Decision: 2026-12-27 — The wait loop comes first in this epic, because epic-transport waits for it.
- Parked: Linux fanout, cooked mode, timeouts, buffer sizes and promiscuous mode need a Python API. Settle this when the epic is refined.
