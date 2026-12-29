---
id: 3
type: story
title: "GitHub restarts jobs that got no machine"
parent: epic-release
covers: ["E05-REQ-11", "E05-REQ-12", "E05-REQ-13", "E05-REQ-14"]
okrs: []
invariants: []
context: ["_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md"]
after: []
refined: true
hitl: false
risk: medium
---

# GitHub restarts jobs that got no machine

## Description

A maintainer opens or merges a pull request and gets the result of the macOS tests without restarting jobs. Until now, a person or an agent had to look after each run, because GitHub cancels a macOS job after about 15 minutes if no machine is free.

## Requirements

- **E05-REQ-11 — Restart:** WHEN a run of the workflows "CI", "Channels on macOS" or "Release" ends and a job got no machine, a workflow shall restart that job about 10 minutes later, until it got a machine or the run had 10 attempts.
- **E05-REQ-12 — Nothing else restarts:** IF a job failed in a step, or a person or a newer push cancelled it, THEN the workflow shall leave it as it is.
- **E05-REQ-13 — Newer runs go first:** IF a pull request is closed, or has a newer commit or a newer run, THEN the workflow shall not restart its older run.
- **E05-REQ-14 — Careful with rights:** The workflow shall never check out or run code, and `actions: write` shall be its only right to change something.

## Invariants & Boundaries

- Binding invariants: none of the package. The limits of the workflow are `E05-REQ-12` to `E05-REQ-14`.
- Must not change: what the three workflows do, and which checks are required.
- A restart of "Release" uploads nothing that the first attempt would not have uploaded.
- Not in this story: more or other macOS machines.

## Verification

| Case / ID | Input / Condition | Expected Observable Output | Check Method |
|---|---|---|---|
| E05-REQ-11 | A job without a machine, once, four times and always | It restarts 10 minutes after each attempt, and stops when it got a machine or after attempt 10 | Simulated GitHub |
| E05-REQ-11 | An old run on `main` whose macOS jobs got no machine | The token of a workflow restarts them | Throwaway branch |
| E05-REQ-12 | A job that failed in a step, one that a person cancelled, one that a newer push cancelled, and one that ended for an unknown reason | None of them restarts. A job without a machine in the same run does. | Simulated GitHub, and the rule applied to all recorded jobs |
| E05-REQ-13 | A newer commit, a newer run of the same commit, or a closed pull request, before and during the pause | No restart | Simulated GitHub, and one closed pull request on GitHub |
| E05-REQ-14 | The workflow file | No checkout, no action, no text from a pull request in a command, and `actions: write` as the only right to change something | `actionlint`, `zizmor` and review |

Verify: Open a pull request that changes a channel, and wait until its macOS job got a machine, without restarting it.

## References

- parent — _bmad-output/initiative-python-bindings/tickets/epic-release/epic-release.md, section Requirements
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, section Structural seed and operations
