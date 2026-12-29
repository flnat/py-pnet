---
id: 2
type: story
title: "Developers copy packets and name unknown numbers"
parent: epic-release
covers: ["E05-REQ-05", "E05-REQ-06", "E05-REQ-07", "E05-REQ-08", "E05-REQ-09", "E05-REQ-10"]
okrs: []
invariants: ["INV-1", "INV-6"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md"]
after: [1]
refined: true
hitl: false
risk: medium
---

# Developers copy packets and name unknown numbers

## Description

A developer passes packets to another process, for example with `multiprocessing`, or keeps them in a dataclass. Until now, `copy.deepcopy` and `pickle` raised a `TypeError` for every object of py-pnet.

A developer also looks up the name of a number from the network. Until now, `ICMPv6Type(143)` raised a `ValueError`, although the guide recommends this call.

## Requirements

- **E05-REQ-05 — Copies:** WHEN a developer copies or pickles a packet, an address, an option, a record or a network interface, the copy shall equal the original.
- **E05-REQ-06 — Copies edit alike:** WHEN a developer calls `replace` on a copy, the result shall equal the result of the same call on the original.
- **E05-REQ-07 — Wrong data:** IF pickled data describes an object that neither parsing nor building can create, THEN loading shall raise an exception.
- **E05-REQ-08 — Unknown numbers:** WHEN a developer looks up a number that fits the field but has no name, the number type shall return a member with that value.
- **E05-REQ-09 — Out of range:** IF a number does not fit the field, THEN the lookup shall raise `ValueError`.
- **E05-REQ-10 — Same members:** Looking up numbers shall not change the iteration, the length or the membership test of a number type.

## Invariants & Boundaries

- Binding invariants: `INV-1` (no panics), `INV-6` (typed api)
- Must not change: what packets return. Numbers stay plain `int`.
- Not in this story: pickles that another version of py-pnet can read.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E05-REQ-05 | `copy.copy`, `copy.deepcopy` and every pickle protocol, for random packets of all 36 types | Equal objects of the same class | Property test |
| E05-REQ-05 | A packet in a dataclass, and one sent to another process | `asdict` works, and the packet arrives unchanged | Automated test |
| E05-REQ-06 | Random changes to a built packet, a parsed one and one with a checksum for addresses, before and after a copy | The same packet or the same error | Property test |
| E05-REQ-07, INV-1 | Shortened, changed and random data in place of the pickled state | A Python exception, or a packet that parsing or building can create. No panic. | Property test |
| E05-REQ-08, E05-REQ-09 | Every number of every number type, and the first one that doesn't fit | A member with that value; `ValueError` | Automated test |
| E05-REQ-10 | Iteration, `len` and `in`, before and after a lookup, on each supported version of Python | No change | Automated test |
| INV-6 | The new calls in the docs | `mypy --strict` accepts them | Type check |

Verify: Send a parsed packet through a `multiprocessing` pool, and print the name of ICMPv6 type 143.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-release/epic-release.md
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-2 to AD-5, AD-15, AD-16) and Consistency conventions

## Notes

- Decision: 2026-12-29 — The maintainer agreed to both parts for the beta.
