---
id: 6
type: story
title: "Developers install the beta and know what 1.0 promises"
parent: epic-release
covers: ["E05-REQ-23", "E05-REQ-24", "E05-REQ-25"]
okrs: ["OKR-2"]
invariants: ["INV-6"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md"]
after: [1, 2, 4, 5, 7]
refined: true
hitl: true
risk: medium
---

# Developers install the beta and know what 1.0 promises

## Description

A developer decides whether to build on py-pnet. The documentation says what a new version may change, and which Python versions and systems it supports. The package calls itself a beta everywhere.

## Requirements

- **E05-REQ-23 — Promise:** The documentation shall say what counts as a breaking change, which Python versions and systems py-pnet supports, and for how long.
- **E05-REQ-24 — Wheels (OKR-2):** WHEN a release is built, the workflow shall install every wheel into a fresh environment and run the tests against it on every v1 platform. IF one of them fails, THEN it shall upload nothing.
- **E05-REQ-25 — Beta:** WHEN the maintainer merges the release pull request, the workflow shall publish a beta. No text in the repository or on PyPI shall call that version an alpha.

## Invariants & Boundaries

- Binding invariants: `INV-6` (typed api)
- The maintainer decides the number of the beta, and merges the release pull request. Merging it publishes to PyPI, which can't be undone.
- The pull request stays a draft until the maintainer has decided.
- Must not change: the workflows, `CHANGELOG.md` and the version numbers. release-please changes the last two in its own pull request.
- Not in this story: publishing 1.0.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E05-REQ-23 | The page with the promise | It answers what breaks, what is supported and for how long, and the README links to it | Review by the maintainer |
| E05-REQ-24, OKR-2 | The release run of the beta | 4 wheels and a source package. All tests pass against each. | CI run |
| E05-REQ-25 | The configuration of release-please, on a copy of the repository | The next version is the beta that the maintainer chose, and later ones count up from it | Dry run |
| E05-REQ-25 | A search for "alpha" in the repository | Only the changelog and the plan still have it | Automated search |
| E05-REQ-25 | `pip install --pre py-pnet` | It installs the beta | An install after the release |

Verify: Run pip install --pre py-pnet on a machine without Rust, and find the promise for 1.0 from the project page.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-release/epic-release.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions, and Consistency conventions
