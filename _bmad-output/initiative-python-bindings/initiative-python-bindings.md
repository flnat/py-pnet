---
type: initiative
title: "Python programs use all of pnet"
parent: none
okrs: [OKR-1, OKR-2, OKR-3]
sources: [_bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md]
companions: [_bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md, _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md]
risk: high
---

# Python programs use all of pnet

## Description

pnet gives Rust programs packet parsing and building, link-layer capture and raw transport sockets. This initiative gives Python programs the same through py-pnet, with a Pythonic API and wheels that need no Rust toolchain.

## Outcome

A Python developer can do with py-pnet what a Rust developer can do with pnet, on Linux and macOS.

## OKRs

| ID | Measure | Baseline | Passable | Good | Excellent | How Measured | Owning Children |
|---|---|---|---|---|---|---|---|
| OKR-1 | Share of the 36 pnet packet types and 2 channel families usable from Python | 0 | 100% of both, every field readable and settable | Passable, plus every constant and checksum helper | Parity with a new pnet release within 30 days | Coverage test against an inventory of pnet's source; every CI run | E01, E02, E03, E04 |
| OKR-2 | Supported platform and Python pairs where `pip install` uses a wheel and the import works | 1 published wheel (Linux x86_64) | 100% of the v1 matrix | Passable, plus musl Linux | Good, plus Windows | Clean-machine install job; every release | E05 |
| OKR-3 | Parse Ethernet, IPv4 and TCP headers and read 5 fields, compared with scapy on the same machine | Unknown | 5× | 20× | 50× | Benchmark in the repository; every release | E01, E05 |

## Capabilities

| ID | Capability / Workstream | Owning Children | OKRs Moved |
|---|---|---|---|
| CAP-1 | Parse and build packets | E01, E04 | OKR-1, OKR-3 |
| CAP-2 | List interfaces; capture and send link-layer frames | E02 | OKR-1 |
| CAP-3 | Send and receive over raw IP transports | E03 | OKR-1 |
| CAP-4 | Install from PyPI without a compiler | E05 | OKR-2 |
| CAP-5 | Read and write capture files | E06 | — |
| E01 | Parse and build core packets | epic-core-packets | OKR-1, OKR-3 |
| E02 | Capture and send on an interface | epic-datalink | OKR-1 |
| E03 | Send and receive over raw transports | epic-transport | OKR-1 |
| E04 | Cover the remaining packet types | epic-remaining-packets | OKR-1 |
| E05 | Release v1 to PyPI, after a beta | epic-release | OKR-2, OKR-3 |
| E06 | Read and write capture files, for version 1.1 | epic-capture-files | — |

## Invariants

- **INV-1 — No panics:** IF input bytes, field values or payload sizes are invalid, THEN py-pnet shall raise a documented Python exception.
- **INV-2 — Interpreter stays live:** py-pnet shall release the GIL during every blocking channel operation.
- **INV-3 — Interruptible waits:** IF the user presses Ctrl-C during a blocking receive on the main thread, THEN py-pnet shall raise `KeyboardInterrupt` within 1 second.
- **INV-4 — Memory safety:** py-pnet shall keep every packet object valid after its channel receives another packet or closes.
- **INV-5 — Permission errors:** IF the operating system denies raw network access, THEN py-pnet shall raise `PermissionError`.
- **INV-6 — Typed API:** py-pnet shall ship a type stub for every public name.
- **INV-7 — Unprivileged packets:** py-pnet shall parse and build packets without elevated privileges.

## Done when

- The coverage test reports 36 of 36 packet types and both channel families (OKR-1), with a round-trip test for each type.
- `pip install py-pnet` uses a wheel and the import works on every v1 platform (OKR-2).
- The benchmark reports at least 5× scapy (OKR-3).
- The privileged and unprivileged test jobs pass on Linux and macOS (INV-1 to INV-7).
- A loop over a file from tcpdump or Wireshark gives its packets, and tcpdump reads what py-pnet saved (CAP-5).

## Boundaries

- Non-goal: a 1:1 copy of the Rust API.
- Non-goal: protocols that pnet does not implement.
- Non-goal: packet dissection displays, a sniffing CLI or a scapy-compatible layer.
- Later: wheels for musl Linux, writing `.pcapng` files, and adding packets to an existing capture file.
- Only if somebody asks: Windows wheels, `asyncio` channels, free-threaded wheels, and pnet's `pcap` and `netmap` backends.
- Touch point: PyPI project `py-pnet` — pre-release and release uploads; owner: E01 for the first alpha, E02 for the next pre-release, E05 for the beta and v1.

## References

- prd — _bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md, section Epic map
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, section Invariants and decisions

## Notes

- Parked: 2026-12-29 — `GRE` returns `offset=None`, but building and `replace` don't accept `None` for it. A small fix for 1.1, outside of E06.
- Decision: 2026-12-29 — Capture files come in 1.1, as E06. They go beyond pnet, so they move no OKR.
- Decision: 2026-12-27 — The epic split comes unchanged from the PRD.
- Decision: 2026-12-27 — A pre-release goes to PyPI at the end of E02.
- Decision: 2026-12-27 — A first alpha, 0.2.0a1, goes to PyPI after E01 already. 0.1.0 is taken by a placeholder from December 2025.
