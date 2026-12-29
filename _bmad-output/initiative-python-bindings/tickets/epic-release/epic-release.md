---
type: epic
title: "Release v1 to PyPI"
parent: initiative-python-bindings
covers: ["CAP-4", "E05"]
okrs: ["OKR-2", "OKR-3"]
invariants: ["INV-1", "INV-2", "INV-3", "INV-4", "INV-5", "INV-6"]
sources: [_bmad-output/initiative-python-bindings/initiative-python-bindings.md, _bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md]
companions: [_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md]
after: []
refined: true
risk: high
---

# Release v1 to PyPI

## Description

Makes py-pnet ready for a beta, and then for 1.0. The features are complete since 0.2.0-alpha.4. What changes now would be expensive to change after 1.0: how a parsed packet ends, the promises about names and versions, and whatever a new user stumbles over.

## Outcome

A developer runs pip install py-pnet, follows a documented example, and knows what stays the same after 1.0.

## OKRs

| ID | Measure | Baseline | Passable | Good | Excellent | How Measured | Owning Stories |
|---|---|---|---|---|---|---|---|
| OKR-2 | Supported platform and Python pairs where `pip install` uses a wheel and the import works | 4 published wheels since 0.2.0a1, for Linux (glibc) and macOS on x86_64 and arm64. Each covers Python 3.12 and later. | 100% of the v1 matrix | Passable, plus musl Linux | Good, plus Windows | Clean-machine install job with Python 3.12 and 3.15; every release | S6 |
| OKR-3 | Parse Ethernet, IPv4 and TCP headers and read 5 fields, compared with scapy on the same machine | 49× (epic-core-packets) | 5× | 20× | 50× | Benchmark in the repository; every release | S1 |

This epic aims for Passable in OKR-2, and must not leave the Good band in OKR-3.

## Invariants

- **INV-1 — No panics:** IF input bytes, field values or payload sizes are invalid, THEN py-pnet shall raise a documented Python exception.
- **INV-2 — Interpreter stays live:** py-pnet shall release the GIL during every blocking channel operation.
- **INV-3 — Interruptible waits:** IF the user presses Ctrl-C during a blocking receive on the main thread, THEN py-pnet shall raise `KeyboardInterrupt` within 1 second.
- **INV-4 — Memory safety:** py-pnet shall keep every packet object valid after its channel receives another packet or closes.
- **INV-5 — Permission errors:** IF the operating system denies raw network access, THEN py-pnet shall raise `PermissionError`.
- **INV-6 — Typed API:** py-pnet shall ship a type stub for every public name.

## Requirements

- **E05-REQ-01 — Own end:** WHEN a developer parses bytes that go on after the end that the packet itself states, `parse` shall leave out the bytes after that end.
- **E05-REQ-02 — Unknown end:** IF a packet states no end, or one that lies inside its header or after the data, THEN `parse` shall keep all bytes.
- **E05-REQ-03 — Nothing hidden:** IF an IPv4 or IPv6 packet does not state a usable length, THEN its `payload` shall hold all bytes after the header.
- **E05-REQ-04 — Documented:** The documentation shall list every packet type that ends by itself, and show how to put a longer payload into a parsed packet.
- **E05-REQ-05 — Copies:** WHEN a developer copies or pickles a packet, an address, an option, a record or a network interface, the copy shall equal the original.
- **E05-REQ-06 — Copies edit alike:** WHEN a developer calls `replace` on a copy, the result shall equal the result of the same call on the original.
- **E05-REQ-07 — Wrong data:** IF pickled data describes an object that neither parsing nor building can create, THEN loading shall raise an exception.
- **E05-REQ-08 — Unknown numbers:** WHEN a developer looks up a number that fits the field but has no name, the number type shall return a member with that value.
- **E05-REQ-09 — Out of range:** IF a number does not fit the field, THEN the lookup shall raise `ValueError`.
- **E05-REQ-10 — Same members:** Looking up numbers shall not change the iteration, the length or the membership test of a number type.
- **E05-REQ-11 — Restart:** WHEN a run of the workflows "CI", "Channels on macOS" or "Release" ends and a job got no machine, a workflow shall restart that job about 10 minutes later, until it got a machine or the run had 10 attempts.
- **E05-REQ-12 — Nothing else restarts:** IF a job failed in a step, or a person or a newer push cancelled it, THEN the workflow shall leave it as it is.
- **E05-REQ-13 — Newer runs go first:** IF a pull request is closed, or has a newer commit or a newer run, THEN the workflow shall not restart its older run.
- **E05-REQ-14 — Careful with rights:** The workflow shall never check out or run code, and `actions: write` shall be its only right to change something.
- **E05-REQ-15 — Right to open channels:** The documentation shall say how a program gets the right to open channels on Linux and on macOS, and what it means for security to give that right to a Python interpreter.
- **E05-REQ-16 — Refused channels:** IF the program lacks the right to open a channel, or the interface does not exist, THEN the error shall say what is wrong and what helps. Its type and `errno` shall stay the same.
- **E05-REQ-17 — Wrong arguments:** IF an argument has the wrong type or a DNS name is empty, THEN the error shall name what is accepted, and shall not show an internal name.
- **E05-REQ-18 — Examples with correct types:** Every Python example in the documentation shall pass `mypy --strict`. Examples may leave out the annotations of their functions, and use a name again.
- **E05-REQ-19 — Field names stay:** The reference shall say that the field names are those of pnet, with a few exceptions, and that they stay. It shall name the pairs that differ between packet types. `[renamed]` in `parity/status.toml` lists the exceptions. IF a later pnet renames a field, THEN py-pnet shall keep its own name.
- **E05-REQ-20 — The other project:** The README and the documentation shall say that `pip install pnet` installs a different project.
- **E05-REQ-21 — Real network:** On Linux x86_64, Linux arm64 and macOS arm64, a program with the package from PyPI shall get an answer to an ARP request from the router, and to a DNS question from a DNS server that is reached through the network card. It shall use `pnet.datalink` for ARP, and both `pnet.datalink` and `pnet.transport` for DNS. macOS never delivers UDP to a raw channel, so there the program shall send through `pnet.transport` and receive through `pnet.datalink`.
- **E05-REQ-22 — Careful check:** The check shall send no other packets, print no addresses, and not stay in the repository.
- **E05-REQ-23 — Promise:** The documentation shall say what counts as a breaking change, which Python versions and systems py-pnet supports, and for how long.
- **E05-REQ-24 — Wheels (OKR-2):** WHEN a release is built, the workflow shall install every wheel into a fresh environment and run the tests against it on every v1 platform. IF one of them fails, THEN it shall upload nothing.
- **E05-REQ-25 — Beta:** WHEN the maintainer merges the release pull request, the workflow shall publish a beta. No text in the repository or on PyPI shall call that version an alpha.
- **E05-REQ-26 — Linux arm64:** The root tests of the channels shall pass on Linux arm64.
- **E05-REQ-27 — Speed (OKR-3):** WHEN the benchmark runs, parsing shall be at least 5 times as fast as with scapy on the same machine.
- **E05-REQ-28 — Fits the length:** IF a developer passes new content to `replace` that doesn't fit a length in the header, and that length is neither computed nor named in the call, THEN `replace` shall raise a `PacketError`. A payload fits if it isn't longer than the length says. Options, the data of options and records, the records of `DNS` and the address of `SLL` and `SLL2` fit if computing the length would give the same number.
- **E05-REQ-29 — What to do:** The error shall name the content, how much of it fits, the length, and the fields to pass as `None`. The same call with these fields shall work. Only if a `USBPcap` states an impossible `header_length`, the next error may name `data_length`.
- **E05-REQ-30 — Nothing else fails:** `replace` shall not raise this error for content that fits, for a length that is computed, named in the call or unknown, or for a call without new content. Content that stays the same is not new.
- **E05-REQ-31 — Building stays free:** Building a packet shall accept a wrong length, as before.

## Story Coverage Matrix

The maintainer agreed to the content on 2026-12-29.

| Story | Chunky Vertical Slice | Requirements Covered | Binding Invariants | OKRs Moved | After | Testable without root |
|---|---|---|---|---|---|---|
| **S1** | Parsed packets end where they say | E05-REQ-01, E05-REQ-02, E05-REQ-03, E05-REQ-04, E05-REQ-27 | INV-1, INV-4, INV-6 | OKR-3 | — | Everything |
| **S2** | Developers copy packets and name unknown numbers | E05-REQ-05, E05-REQ-06, E05-REQ-07, E05-REQ-08, E05-REQ-09, E05-REQ-10 | INV-1, INV-6 | — | S1 | Everything |
| **S3** | GitHub restarts jobs that got no machine | E05-REQ-11, E05-REQ-12, E05-REQ-13, E05-REQ-14 | — | — | — | Everything, against a simulated GitHub |
| **S4** | Developers get the right to open channels and understand errors | E05-REQ-15, E05-REQ-16, E05-REQ-17, E05-REQ-18, E05-REQ-19, E05-REQ-20 | INV-1, INV-5, INV-6 | — | — | Everything except the capability on Linux |
| **S5** | Channels work on a real network and on Linux arm64 | E05-REQ-21, E05-REQ-22, E05-REQ-26 | INV-2, INV-3, INV-4, INV-5 | — | — | Nothing |
| **S6** | Developers install the beta and know what 1.0 promises | E05-REQ-23, E05-REQ-24, E05-REQ-25 | INV-6 | OKR-2 | S1, S2, S4, S5, S7 | Everything |
| **S7** | Edited packets keep all of their new content | E05-REQ-28, E05-REQ-29, E05-REQ-30, E05-REQ-31 | INV-1, INV-6 | — | S1, S2 | Everything |

S1, S3, S4 and S5 can run at the same time.

## Done when

- The install job passes on a clean machine for every v1 platform (OKR-2).
- A new user completes the documented example without help from the source code.
- The channels of the published package work on a real network, on Linux and on macOS.
- The beta is on PyPI, and later 1.0. The maintainer decides both.

## Boundaries

- Non-goal: Windows, free-threaded Python and `asyncio`, unless somebody asks for them.
- Later: reading and writing capture files, and wheels for musl Linux.
- Must not change: the field names. They stay as in pnet.

## References

- parent — _bmad-output/initiative-python-bindings/initiative-python-bindings.md, section Capabilities
- prd — _bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md, section Epic map
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, section Capability map

## Notes

- Decision: 2026-12-29 — The goal is a beta, and then 1.0. The maintainer agreed to the content of the six stories.
- Decision: 2026-12-29 — The field names stay as in pnet, also where two packet types name the same thing differently.
- Decision: 2026-12-29 — `parse` leaves out the bytes after a packet's own end.
- Decision: 2026-12-29 — Reading and writing capture files and wheels for musl Linux come later. Windows, free-threaded Python and `asyncio` come only if somebody asks.
- Decision: 2026-12-29 — S1 and S4 both change the documentation. S1 owns everything about bytes after a packet and about a longer payload in a parsed packet, S4 the rest. So neither waits for the other.
- Decision: 2026-12-29 — The check on a real network uses the network card of GitHub's machines, in a temporary pull request that is closed without a merge.
- Finding: 2026-12-29 — The README, the package metadata and the install job exist since the first alpha (story 4 of epic-core-packets). This epic only corrects them.
- Decision: 2026-12-29 — S5 uses 0.2.0a4 and doesn't wait for S4, which changes the errors of the channels afterwards. That is accepted, because nothing else about sending and receiving changes before the beta.
- Finding: 2026-12-29 — From 2026-12-28 09:43 to 2026-12-29 08:11 (UTC), 72 of 99 macOS jobs never started, counting each attempt. GitHub had no machine for 58 of them. The others were replaced by a newer push or cancelled by a person, so S3 looks at the reason and not only at the missing steps.
- Decision: 2026-12-29 — The beta is 1.0.0-beta.1. It has been on PyPI since 18:34 UTC.
- Decision: 2026-12-29 — Each version of Python is supported for about 5 years. A name first raises a `DeprecationWarning` in at least one version before it goes away.
- Decision: 2026-12-29 — There is no waiting time between the beta and 1.0.0, because py-pnet has no users yet. Reading and writing capture files is the next epic, for 1.1.
- Finding: 2026-12-29 — The commit that leads to 1.0.0 needs three things. `Release-As: 1.0.0` names the version, because without a `feat` or `fix` after the last beta no release pull request opens. It has to be in the override block of the pull request text, as in #46, or in the commit message, because the squash commit doesn't take over the pull request text, and release-please reads only the block in it. The line above it starts with `feat:`, because `docs:` or `chore:` would add a section with that name to the changelog. The four settings for pre-releases have to go from `release-please-config.json` (`versioning`, `prerelease`, `prerelease-type` and `bump-minor-pre-major`), because the next fix would give 1.0.1-beta.1 with them. The word "beta" has to go from `README.md`, `docs/index.md`, `docs/versions.md`, `SECURITY.md` and the classifier in `pyproject.toml`, because the page on PyPI can't be changed later.
- Decision: 2026-12-29 — `replace` raises an error if new content goes beyond the length that the packet states. That is S7, the last feature before the beta.
- Decision: 2026-12-29 — It also raises the error for content that is shorter than stated, except for payloads. S7 covers this too.
- Decision: 2026-12-29 — From 1.0 on, the last two minor versions get security fixes. `CONTRIBUTING.md` describes how to release one for an older version, and #51 prepares the workflows. Two settings are still missing. They are needed when the first older version gets a branch: the environment `pypi` has to allow it, and a ruleset has to protect it.
- Decision: 2026-12-29 — The root tests on Linux arm64 run in CI for every pull request, and `main` requires them.
