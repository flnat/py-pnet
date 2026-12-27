---
id: 2
type: story
title: "Developers list network interfaces"
parent: epic-datalink
covers: ["E02-REQ-07", "E02-REQ-08"]
okrs: []
invariants: ["INV-6"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md", "_bmad-output/initiative-python-bindings/tickets/epic-datalink/channels-plan.md"]
after: []
refined: true
hitl: false
risk: low
---

# Developers list network interfaces

## Description

A developer lists the network interfaces with their addresses, flags and state, without root. `pnet.datalink` becomes a public module.

## Requirements

- **E02-REQ-07 — List interfaces:** WHEN a developer calls `interfaces()`, `pnet.datalink` shall return every interface with its name, index, addresses, flags and state.
- **E02-REQ-08 — Hidden hardware address:** IF the system reports no hardware address or macOS hides it, THEN `mac` shall be `None`.

## Invariants & Boundaries

- Binding invariants: `INV-6` (typed api)
- Must not change: The type stub is the same on Linux and macOS.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E02-REQ-07 | The interfaces of the computer that runs the test | Names, addresses, network sizes and flags match `ip` on Linux and `ifconfig` on macOS; names and indexes match Python's `socket` module | Automated test |
| E02-REQ-07 | No free file number on Linux | `OSError` with `EMFILE` instead of an empty list | Automated test |
| E02-REQ-07 | An interface that disappears during the listing | It is not listed | Automated test |
| E02-REQ-08 | No address, only zeros, and the placeholder of macOS | `None` | Automated test |
| INV-6 | The stub generated on Linux | The same as the committed one from macOS | CI run |

Verify: Compare interfaces() with the output of the system's own tool on Linux and macOS.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-datalink/epic-datalink.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-1, AD-8, AD-9, AD-11) and Consistency conventions
