---
type: epic
title: "Capture and send on an interface"
parent: initiative-python-bindings
covers: ["CAP-2", "E02"]
okrs: ["OKR-1"]
invariants: ["INV-1", "INV-2", "INV-3", "INV-4", "INV-5", "INV-6"]
sources: [_bmad-output/initiative-python-bindings/initiative-python-bindings.md, _bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md]
companions: [_bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, _bmad-output/initiative-python-bindings/tickets/epic-datalink/channels-plan.md]
after: []
refined: true
risk: high
---

# Capture and send on an interface

## Description

Adds interface listing and datalink channels. It also builds the wait loop that every channel uses, and ends with the pre-release on PyPI.

## Outcome

A developer lists interfaces, then receives and sends frames through a context-managed, iterable channel.

## OKRs

| ID | Measure | Baseline | Passable | Good | Excellent | How Measured | Owning Stories |
|---|---|---|---|---|---|---|---|
| OKR-1 | Share of the 36 pnet packet types and 2 channel families usable from Python | 0 | 100% of both, every field readable and settable | Passable, plus every constant and checksum helper | Parity with a new pnet release within 30 days | Coverage test against an inventory of pnet's source; every CI run | S5 |

## Invariants

- **INV-1 — No panics:** IF input bytes, field values or payload sizes are invalid, THEN py-pnet shall raise a documented Python exception.
- **INV-2 — Interpreter stays live:** py-pnet shall release the GIL during every blocking channel operation.
- **INV-3 — Interruptible waits:** IF the user presses Ctrl-C during a blocking receive on the main thread, THEN py-pnet shall raise `KeyboardInterrupt` within 1 second.
- **INV-4 — Memory safety:** py-pnet shall keep every packet object valid after its channel receives another packet or closes.
- **INV-5 — Permission errors:** IF the operating system denies raw network access, THEN py-pnet shall raise `PermissionError`.
- **INV-6 — Typed API:** py-pnet shall ship a type stub for every public name.

## Requirements

- **E02-REQ-01 — Timeout:** IF no data arrives before the caller's timeout, THEN the wait loop shall raise `TimeoutError`.
- **E02-REQ-02 — Interrupt:** IF a signal handler raises during a wait on the main thread, THEN the wait loop shall raise that exception within 1 second.
- **E02-REQ-03 — Other threads:** WHILE the wait loop waits, the wait loop shall let other Python threads run.
- **E02-REQ-04 — Close during a wait:** WHEN one thread closes a channel, a wait in another thread shall raise `ChannelClosedError` within 1 second.
- **E02-REQ-05 — Interrupted system call:** IF a system call is interrupted and no signal handler raises, THEN the wait loop shall continue with the remaining time.
- **E02-REQ-06 — Busy receiver:** WHILE another thread holds the receiver, the wait loop shall apply the caller's timeout and check signals.
- **E02-REQ-07 — List interfaces:** WHEN a developer calls `interfaces()`, `pnet.datalink` shall return every interface with its name, index, addresses, flags and state.
- **E02-REQ-08 — Hidden hardware address:** IF the system reports no hardware address or macOS hides it, THEN `mac` shall be `None`.
- **E02-REQ-09 — Open by name:** WHEN a developer passes an interface or its name to `open_channel`, `pnet.datalink` shall return a channel on that interface.
- **E02-REQ-10 — Unknown interface:** IF the interface does not exist or has index 0, THEN `open_channel` shall raise `OSError` with `ENODEV`.
- **E02-REQ-11 — Permission:** IF the system denies access, THEN `open_channel` shall raise `PermissionError` with its `errno`, on Linux and on macOS.
- **E02-REQ-12 — Send and receive:** WHEN a developer sends a frame, a channel on the other end shall return the same bytes from `receive`.
- **E02-REQ-13 — Iterate:** WHILE a channel is open, iterating over it shall yield each frame. WHEN it closes, the iteration shall end.
- **E02-REQ-14 — Close:** WHEN a developer closes a channel or leaves its `with` block, the channel shall release its file. IF a developer then sends or receives, THEN the channel shall raise `ChannelClosedError`.
- **E02-REQ-15 — Large frames:** The channel shall receive a frame of 65,550 bytes complete with the default options.
- **E02-REQ-16 — Interface goes down:** IF the interface goes down, THEN the channel shall raise `OSError` with an `errno`.
- **E02-REQ-17 — No link header:** WHEN a frame arrives on an interface without a link header, such as `lo0` on macOS or `tun` on Linux, the channel shall return it with a 14-byte Ethernet header and the matching EtherType. IF the interface has a link header other than Ethernet, THEN `open_channel` shall raise `NotImplementedError`.
- **E02-REQ-18 — Many open files:** IF the next file number is 1024 or higher on macOS, THEN `open_channel` shall raise `OSError` with `EMFILE`.
- **E02-REQ-19 — Short frame:** IF a frame is shorter than its link header, THEN `send` shall raise `PacketError`.
- **E02-REQ-20 — Linux options:** On Linux, `open_channel` shall offer promiscuous mode, one EtherType without the link header, fanout with 6 types, and an existing socket.
- **E02-REQ-21 — Options on macOS:** IF a developer passes a Linux-only option on macOS, THEN `open_channel` shall raise `NotImplementedError` that names the option.
- **E02-REQ-22 — Existing socket:** WHEN a developer passes `socket_fd`, the developer's own socket shall stay open.
- **E02-REQ-23 — Parity (OKR-1):** The parity test shall report every datalink option and method as bound, or as excluded with a reason.
- **E02-REQ-24 — Privileged tests:** CI shall run the channel tests as root on virtual interfaces only: on Linux for every pull request, on macOS after each merge to `main`.
- **E02-REQ-25 — Documentation:** The documentation shall show how to list interfaces, capture and send, and shall name the differences between Linux and macOS.

## Story Coverage Matrix

The maintainer agreed to the stories on 2026-12-27.

| Story | Chunky Vertical Slice | Requirements Covered | Binding Invariants | OKRs Moved | After | Testable without root |
|---|---|---|---|---|---|---|
| **S1** | Waits end on time, on Ctrl-C and on close | E02-REQ-01, E02-REQ-02, E02-REQ-03, E02-REQ-04, E02-REQ-05, E02-REQ-06 | INV-2, INV-3 | — | — | All of it, with a simulated channel |
| **S2** | Developers list network interfaces | E02-REQ-07, E02-REQ-08 | INV-6 | — | — | All of it |
| **S3** | Developers capture and send frames on Linux | E02-REQ-09, E02-REQ-10, E02-REQ-11, E02-REQ-12, E02-REQ-13, E02-REQ-14, E02-REQ-15, E02-REQ-16, E02-REQ-19, E02-REQ-24 | INV-1 to INV-6 | — | S1, S2 | Unknown interface, permission, short frame |
| **S4** | Developers capture and send frames on macOS | E02-REQ-17, E02-REQ-18 | INV-1 to INV-6 | — | S3 | Permission, many open files, header correction on recorded bytes |
| **S5** | Developers tune a capture on Linux | E02-REQ-17, E02-REQ-20, E02-REQ-21, E02-REQ-22, E02-REQ-23 | INV-1, INV-6 | OKR-1 | S3 | Options on macOS, invalid values, parity |
| **S6** | Developers follow the channel documentation | E02-REQ-25 | INV-5, INV-6 | — | S4, S5 | Everything except the examples that open a channel |

S1 comes first, because epic-transport needs it too. S2 can run at the same time. S3 also adds the root step to CI. The pre-release needs no story: merging the release pull request publishes it.

## Done when

- A script captures a frame that it sent, on Linux and on macOS, using the pre-release installed from PyPI.
- The coverage test reports the datalink channel family as bound (OKR-1).
- A blocked receive ends within 1 second of Ctrl-C (INV-3), and other threads keep running (INV-2).

## Boundaries

- Non-goal: transport channels, owned by epic-transport.
- Non-goal: the `pcap` and `netmap` backends.

## References

- parent — _bmad-output/initiative-python-bindings/initiative-python-bindings.md, section Capabilities
- prd — _bmad-output/initiative-python-bindings/prd-python-bindings/prd-python-bindings.md, section Epic map
- architecture — _bmad-output/initiative-python-bindings/arch-spine-python-bindings/arch-spine-python-bindings.md, section Capability map

## Notes

- Decision: 2026-12-27 — The wait loop comes first in this epic, because epic-transport waits for it.
- Decision: 2026-12-27 — The maintainer agreed to [channels-plan.md](channels-plan.md): root tests only on GitHub's machines, an error for Linux-only options on macOS, plain bytes from `receive`, and corrections for pnet's bugs in py-pnet. It holds the Python API, the test plan and 24 findings in pnet.
- Decision: 2026-12-27 — The maintainer does not want bug reports at libpnet for now.
- Decision: 2026-12-27 — A finding that was only read needs a test that shows it before py-pnet works around it, where a test is possible. If it turns out to be wrong, the workaround is dropped.
- Finding: 2026-12-27 — pnet loses the VLAN tag of received frames on Linux. py-pnet therefore receives them itself on the socket that pnet set up (AD-13).
- The "Done when" script is the example in `docs/recipes.md` that sends a frame and captures it. After the release, it runs with the package from PyPI on GitHub's Linux and macOS machines, together with the IPv4 ping from `docs/channels.md`, because no channel of `pnet.transport` from the released packages has been opened yet either. That needs no new or changed workflow:
  1. A draft pull request adds one test file in `tests/channels`. That starts the workflows "CI" on Linux and "Channels on macOS".
  2. A test without root creates the virtual environment `/tmp/published` and installs the release there with `uv pip install --python /tmp/published/bin/python --no-config --only-binary :all: py-pnet==<version>`. Without `--python`, uv would take the environment of the project. The tests as a normal user run before those as root, which have no internet on Linux.
  3. A test as root runs the example and the ping with the Python of that environment, in an empty folder. It also checks that `pnet` comes from that environment and has the version of the release.
  4. The pull request is closed without a merge. This epic and epic-transport record both runs.
