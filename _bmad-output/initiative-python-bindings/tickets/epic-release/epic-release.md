---
type: epic
title: "Release v1 to PyPI"
parent: initiative-python-bindings
covers: ["CAP-4", "E05"]
okrs: ["OKR-2"]
invariants: ["INV-6"]
sources: [_bmad-output/initiative-python-bindings/initiative-python-bindings.md, _bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md]
companions: [_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md]
after: []
refined: false
risk: medium
---

# Release v1 to PyPI

## Description

Publishes v1 with wheels for Linux and macOS on x86_64 and arm64, and documentation that a new user can follow.

## Outcome

A developer runs pip install py-pnet and follows a documented example.

## OKRs

| ID | Measure | Baseline | Passable | Good | Excellent | How Measured | Owning Stories |
|---|---|---|---|---|---|---|---|
| OKR-2 | Supported platform and Python pairs where `pip install` uses a wheel and the import works | 1 published wheel (Linux x86_64) | 100% of the v1 matrix | Passable, plus musl Linux | Good, plus Windows | Clean-machine install job; every release | Set at refinement |

## Invariants

- **INV-6 — Typed API:** py-pnet shall ship a type stub for every public name.

## Done when

- The install job passes on a clean machine for every v1 platform (OKR-2).
- A new user completes the documented example without help from the source code.

## Boundaries

- Non-goal: Windows, musl Linux and free-threaded wheels.

## References

- parent — _bmad-output/initiative-python-bindings/initiative-python-bindings.md, section Capabilities
- prd — _bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md, section Epic map
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, section Capability map

## Notes

- Parked: README, package metadata and permission guidance for each platform are detailed when the epic is refined.
