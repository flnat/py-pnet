---
id: 4
type: story
title: "Developers get the right to open channels and understand errors"
parent: epic-release
covers: ["E05-REQ-15", "E05-REQ-16", "E05-REQ-17", "E05-REQ-18", "E05-REQ-19", "E05-REQ-20"]
okrs: []
invariants: ["INV-1", "INV-5", "INV-6"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md", "_bmad-output/initiative-python-bindings/tickets/epic-datalink/channels-plan.md"]
after: []
refined: true
hitl: false
risk: medium
---

# Developers get the right to open channels and understand errors

## Description

A developer who opens a channel for the first time gets `Operation not permitted`. The documentation says that `CAP_NET_RAW` is enough on Linux, but not how to grant it. Now the error says what is missing, and the documentation shows how to get it and what that means for security.

## Requirements

- **E05-REQ-15 — Right to open channels:** The documentation shall say how a program gets the right to open channels on Linux and on macOS, and what it means for security to give that right to a Python interpreter.
- **E05-REQ-16 — Refused channels:** IF the program lacks the right to open a channel, or the interface does not exist, THEN the error shall say what is wrong and what helps. Its type and `errno` shall stay the same.
- **E05-REQ-17 — Wrong arguments:** IF an argument has the wrong type or a DNS name is empty, THEN the error shall name what is accepted, and shall not show an internal name.
- **E05-REQ-18 — Examples with correct types:** Every Python example in the documentation shall pass `mypy --strict`. Examples may leave out the annotations of their functions, and use a name again.
- **E05-REQ-19 — Field names stay:** The reference shall say that the field names are those of pnet, with a few exceptions, and that they stay. It shall name the pairs that differ between packet types. `[renamed]` in `parity/status.toml` lists the exceptions. IF a later pnet renames a field, THEN py-pnet shall keep its own name.
- **E05-REQ-20 — The other project:** The README and the documentation shall say that `pip install pnet` installs a different project.

## Invariants & Boundaries

- Binding invariants: `INV-1` (no panics), `INV-5` (permission errors), `INV-6` (typed api)
- Must not change: the type and the `errno` of errors, and the field names.
- The packages have to pass their tests without mypy, so the test of the examples is skipped if mypy is missing.
- Not in this story: bytes after a packet and longer payloads in the documentation. Story 1 owns them.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E05-REQ-15 | A program with only `CAP_NET_RAW`, as the documentation shows it | It opens a channel on Linux | Test as root in CI |
| E05-REQ-16, INV-5 | `open_channel` of both modules as a normal user, and an interface that does not exist | The same type and `errno` as before, and a text that says what helps | Automated test on Linux and macOS |
| E05-REQ-17, INV-1 | Wrong types for each kind of argument that accepts several types, and an empty DNS name | The error names what is accepted, and no internal name | Automated test |
| E05-REQ-18, INV-6 | All Python code in the README and the documentation | `mypy --strict` accepts it, except for functions without annotations and names that are used again. The recipe about IPv6 extension headers also passes pyright. | Automated test, and pyright by hand |
| E05-REQ-18 | The tests of an installed package without mypy | They pass, and skip the test of the types | `scripts/test_package.sh` |
| E05-REQ-19 | The pairs of names in the reference | Each name is a field of the named class | Automated test |
| E05-REQ-20 | The README and the start page | Both warn of `pip install pnet` | Review |

Verify: Open a channel as a normal user, and follow the error message and the documentation until it works.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-release/epic-release.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions, and Consistency conventions
