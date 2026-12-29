---
id: 7
type: story
title: "Edited packets keep all of their new content"
parent: epic-release
covers: ["E05-REQ-28", "E05-REQ-29", "E05-REQ-30", "E05-REQ-31"]
okrs: []
invariants: ["INV-1", "INV-6"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md"]
after: [1, 2]
refined: true
hitl: false
risk: medium
---

# Edited packets keep all of their new content

## Description

A developer gives a parsed packet a longer payload with `replace`. The packet still states its old length, because a parsed packet keeps its lengths. Until now, the end of the new payload was lost without a warning when somebody parsed the bytes. With fewer options, the start of the payload was read as options. Now `replace` raises an error that says what to pass.

## Requirements

- **E05-REQ-28 — Fits the length:** IF a developer passes new content to `replace` that doesn't fit a length in the header, and that length is neither computed nor named in the call, THEN `replace` shall raise a `PacketError`. A payload fits if it isn't longer than the length says. Options, the data of options and records, the records of `DNS` and the address of `SLL` and `SLL2` fit if computing the length would give the same number.
- **E05-REQ-29 — What to do:** The error shall name the content, how much of it fits, the length, and the fields to pass as `None`. The same call with these fields shall work. Only if a `USBPcap` states an impossible `header_length`, the next error may name `data_length`.
- **E05-REQ-30 — Nothing else fails:** `replace` shall not raise this error for content that fits, for a length that is computed, named in the call or unknown, or for a call without new content. Content that stays the same is not new.
- **E05-REQ-31 — Building stays free:** Building a packet shall accept a wrong length, as before.

## Invariants & Boundaries

- Binding invariants: `INV-1` (no panics), `INV-6` (typed api)
- Must not change: what `replace` returns when it raises no error, and how fast it is.
- A copy or a loaded pickle behaves like its original (AD-15).
- Not in this story: `Ethernet` and `VLAN` with a length in `ethertype`, and the payload of `DNS`. `parse` keeps all of their bytes.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E05-REQ-28 | Content that is too large, and too small where that matters, for every length of every type, in a parsed packet, in one with a length that was passed, and in copies of both | `PacketError` | Automated test |
| E05-REQ-28, E05-REQ-29 | Random new content for parsed packets of all 36 types | Either `parse` reads all of it again, or `replace` raises an error and the same call with the fields from the message works | Property test |
| E05-REQ-29 | The message for every length | The exact text | Automated test |
| E05-REQ-30 | Content that fits; a length that is computed, named, unknown or already wrong | No error | Automated test |
| E05-REQ-28, E05-REQ-30 | Random changes, one after another | An error exactly when new content doesn't fit a length that stays | Property test |
| E05-REQ-28 | Random new content for parsed packets | An error exactly when computing the length gives another number, except for shorter payloads | Property test |
| E05-REQ-31 | Random packets with random lengths | Building works as before | Property test |
| INV-6 | The examples in the docs | `mypy --strict` accepts them | Type check |

Verify: Give a parsed IPv4 packet a longer payload, and follow the error message until it works.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-release/epic-release.md
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions (AD-4, AD-14, AD-15, AD-17) and Consistency conventions

## Notes

- Decision: 2026-12-29 — The maintainer wants an error, and no length that changes without being asked.
- Decision: 2026-12-29 — The error also covers content that is shorter than stated, except for payloads.
