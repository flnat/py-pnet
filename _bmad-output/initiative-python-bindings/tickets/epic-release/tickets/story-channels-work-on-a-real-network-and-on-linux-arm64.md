---
id: 5
type: story
title: "Channels work on a real network and on Linux arm64"
parent: epic-release
covers: ["E05-REQ-21", "E05-REQ-22", "E05-REQ-26"]
okrs: []
invariants: ["INV-2", "INV-3", "INV-4", "INV-5"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md", "_bmad-output/initiative-python-bindings/tickets/epic-datalink/channels-plan.md"]
after: []
refined: true
hitl: false
risk: medium
---

# Channels work on a real network and on Linux arm64

## Description

Until now, every test of the channels ran on loopback or virtual interfaces, and none on Linux arm64. This check shows once that a program with the package from PyPI also works on a real network card.

## Requirements

- **E05-REQ-21 — Real network:** On Linux x86_64, Linux arm64 and macOS arm64, a program with the package from PyPI shall get an answer to an ARP request from the router, and to a DNS question from a DNS server that is reached through the network card. It shall use `pnet.datalink` for ARP, and both `pnet.datalink` and `pnet.transport` for DNS. macOS never delivers UDP to a raw channel, so there the program shall send through `pnet.transport` and receive through `pnet.datalink`.
- **E05-REQ-22 — Careful check:** The check shall send no other packets, print no addresses, and not stay in the repository.
- **E05-REQ-26 — Linux arm64:** The root tests of the channels shall pass on Linux arm64.

## Invariants & Boundaries

- Binding invariants: `INV-2` (interpreter stays live), `INV-3` (interruptible waits), `INV-4` (memory safety), `INV-5` (permission errors)
- The maintainer agreed to use the network card of GitHub's machines.
- Must not change: `main`. The pull request is closed without a merge, and the result goes into the result file.
- Not in this story: scanning, packets to any other host, and a test that needs the internet and stays.
- The check uses 0.2.0a4. Story 4 changes the errors of the channels afterwards. That is accepted, because nothing else about sending and receiving changes before the beta.
- If the network of a machine answers no ARP or DNS, the result says so. The check doesn't look for another host.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E05-REQ-21 | An ARP request for the address of the router, through `pnet.datalink` | An ARP reply from that address within a few seconds | One run on each of the three systems |
| E05-REQ-21 | A DNS question as a UDP packet to a DNS server that is reached through the network card, once through `pnet.datalink` and once through `pnet.transport` | A DNS answer with the same identifier to each. On macOS, `pnet.datalink` receives both. | One run on each of the three systems |
| E05-REQ-26, INV-2 to INV-5 | `tests/channels` as root on Linux arm64, in a network of its own | All tests pass | One run with Python 3.12 and 3.15 |
| E05-REQ-22 | The log of the run | No address, and at most a few packets sent | Review before the pull request opens |

Verify: Read the log of the run: each system reports an answer from the router and from a DNS server.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-release/epic-release.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, sections Invariants and decisions, and Consistency conventions
