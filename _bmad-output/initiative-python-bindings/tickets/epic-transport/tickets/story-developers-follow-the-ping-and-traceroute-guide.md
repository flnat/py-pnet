---
id: 4
type: story
title: "Developers follow the ping and traceroute guide"
parent: epic-transport
covers: ["E03-REQ-15"]
okrs: []
invariants: ["INV-5", "INV-6"]
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md", "_bmad-output/initiative-python-bindings/tickets/epic-datalink/channels-plan.md"]
after: [2, 3]
refined: true
hitl: false
risk: low
---

# Developers follow the ping and traceroute guide

## Description

A developer follows a ping and a traceroute in the documentation. The guide gets a page for raw IP channels, and the examples get a traceroute script.

## Requirements

- **E03-REQ-15 — Documentation:** The documentation shall hold a ping and a traceroute, and shall say that macOS never delivers TCP or UDP to a raw socket.

## Invariants & Boundaries

- Binding invariants: `INV-5` (permission errors), `INV-6` (typed api)
- The ping script without root stays, because most users don't need more.
- Not in this story: the datalink channels. Epic-datalink documents them.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E03-REQ-15 | The code on the page | It prints what the page says, on Linux and macOS | Automated test as root |
| E03-REQ-15 | The script and a host behind a router, on Linux | It prints both, as the docs show | Automated test as root, in networks of its own |
| E03-REQ-15 | The script and the computer itself | One line with its address, on Linux and macOS | Automated test as root |
| E03-REQ-15 | TCP and UDP on both systems | Linux delivers both, macOS neither | Automated test as root |
| INV-6 | The script | It passes the strict type check | CI run |

Verify: Run the examples of the documentation in CI.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-transport/epic-transport.md, section Requirements
- plan — _bmad-output/initiative-python-bindings/tickets/epic-datalink/channels-plan.md, sections Python API and Tests
