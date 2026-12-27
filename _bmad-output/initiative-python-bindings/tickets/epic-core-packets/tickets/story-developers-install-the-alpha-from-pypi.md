---
id: 4
type: story
title: "Developers install the alpha from PyPI"
parent: epic-core-packets
covers: ["E01-REQ-31", "E01-REQ-32", "E01-REQ-33", "E01-REQ-34"]
okrs: ["OKR-2"]
invariants: ["INV-6", "INV-7"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md"]
after: [3]
refined: true
hitl: true
risk: medium
---

# Developers install the alpha from PyPI

## Description

A developer installs py-pnet 0.2.0a1 without Rust and follows the examples on the project page. This also proves the release pipeline before the channels make the build harder.

## Requirements

- **E01-REQ-31 — Wheels:** WHEN a release is built, the workflow shall produce wheels for Linux (glibc) and macOS on x86_64 and arm64, and a source package.
- **E01-REQ-32 — Package test:** IF the tests fail against an installed wheel or source package, THEN the workflow shall upload nothing.
- **E01-REQ-33 — Tagged upload:** WHEN a version tag is pushed, the workflow shall upload the packages to PyPI through trusted publishing. IF the tag differs from the package version, THEN the workflow shall upload nothing.
- **E01-REQ-34 — Project page:** The README shall hold install instructions and examples that a test runs.

## Invariants & Boundaries

- Binding invariants: `INV-6` (typed api), `INV-7` (unprivileged packets)
- Must not change: The packet API.
- Non-goal: Windows, musl Linux and free-threaded wheels.
- The maintainer registers the trusted publisher on PyPI and approves the first tag.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E01-REQ-31, 32 | A manual run of the release workflow | 4 wheels and a source package; all tests pass against each | CI run |
| E01-REQ-33 | The tag `v0.2.0a1` | The packages are on PyPI | CI run, then an install |
| E01-REQ-34 | The README examples | They run and print the documented output | Automated test |

Verify: On a machine without Rust, run pip install py-pnet and then the README examples.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-core-packets/epic-core-packets.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, section Invariants and decisions (AD-10)

## Notes

- Decision: 2026-12-27 — macOS wheels are not built on pull requests, because macOS runners are often unavailable. The manual run and the tag build them.
- Decision: 2026-12-27 — The maintainer deletes the 0.1.0 placeholder from PyPI after the upload, so a plain install picks the alpha.
