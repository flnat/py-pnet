---
title: "Python bindings for pnet"
template: prd
version: 1.8.0
status: final
created: 2026-12-27
updated: 2026-12-29
sources:
  - https://github.com/libpnet/libpnet/tree/v0.35.0
  - Cargo.toml
  - pyproject.toml
  - src/lib.rs
---

# Python bindings for pnet

## Table of Contents

- [Problem and users](#problem-and-users)
- [OKRs](#okrs)
- [Scope and non-goals](#scope-and-non-goals)
- [Invariants](#invariants)
- [Shared nouns and seams](#shared-nouns-and-seams)
- [Journeys](#journeys)
- [Capabilities Matrix](#capabilities-matrix)
- [Epic map](#epic-map)
- [Deferred decisions and risks](#deferred-decisions-and-risks)

## Problem and users

For the maintainer, the architect and the coding agents that build py-pnet. It builds on pnet 0.35.0 and on this repository, which today is an unmodified maturin scaffold with one hello-world function.

pnet gives Rust programs packet parsing and building, link-layer capture and send, and raw transport sockets. Python programs cannot use it. py-pnet exposes all of it through an API that reads like Python, and installs without a Rust toolchain.

- **Primary user:** a Python developer who writes network tools, such as scanners, monitors and protocol tests, and wants typed, compiled packet handling.
- **Not for:** people who need a ready-made packet analyser, or an interactive packet shell.

## OKRs

**Objective: a Python developer can do with py-pnet what a Rust developer can do with pnet, and can rely on it.** The maintainer agreed all bands on 2026-12-27.

| ID | Measure | Today | Passable | Good | Excellent | Measured by, and when | Epics |
|---|---|---|---|---|---|---|---|
| **OKR-1 — Parity** | Share of the 36 pnet packet types and 2 channel families usable from Python | 0 | 100% of both, every field readable and settable | Passable, plus every constant and checksum helper | Parity with a new pnet release within 30 days | Coverage test comparing the Python API with an inventory of pnet's source; every CI run | E01–E04 |
| **OKR-2 — Install without Rust** | Supported platform and Python pairs where `pip install` uses a wheel and the import works | 1 published wheel (Linux x86_64) | 100% of the v1 matrix | Passable, plus musl Linux | Good, plus Windows | Clean-machine install job; every release | E05 |
| **OKR-3 — Speed** | Parse Ethernet, IPv4 and TCP headers and read 5 fields, compared with scapy on the same machine | Unknown | 5× | 20× | 50× | Benchmark in the repository; every release | E01, E05 |

**Counter-metric:** the number of parity types without a round-trip test (build, serialise, parse, compare) stays at 0. It keeps Parity (OKR-1) honest.

## Scope and non-goals

**In v1**

- All 36 packet types in `pnet_packet`, with their constants and checksum helpers.
- Network interface listing.
- Datalink channels: send, receive and the options that apply on Linux and macOS, including Linux fanout and cooked mode.
- Transport channels: layer 4 over IPv4 and IPv6, and layer 3 over IPv4 only, as in pnet.
- A Pythonic API: context managers, iterators, exceptions, `ipaddress` objects and keyword-argument packet builders.
- Type stubs for the whole public API.
- Wheels for Linux and macOS on x86_64 and arm64, for Python 3.12 and later. [ASSUMPTION: architectures are proposed; the Python floor comes from `pyproject.toml`.]

**In 1.1**

- Reading `.pcap` and `.pcapng` files, and writing `.pcap` files. pnet reads them only through its optional `pcap` backend, without times. But nearly everyone who works with packets has such files.

**Later**

| Item | What would bring it in |
|---|---|
| Wheels for musl Linux | Agreed for later on 2026-12-29, without a date. |
| Writing `.pcapng` files, and adding packets to an existing capture file | A user asks. |
| Windows wheels | A user asks. The build needs `Packet.lib` and each user needs Npcap. |
| `asyncio` channels | A user asks. |
| Free-threaded Python wheels | A user asks. |
| pnet's optional `pcap` and `netmap` backends | A user needs one. Each adds a system dependency. [ASSUMPTION: "all the channels" means the default backends.] |

**Never**

- A 1:1 copy of the Rust API, such as `MutableTcpPacket`.
- Protocols that pnet does not implement.
- Packet dissection displays, a sniffing CLI or a scapy-compatible layer.

**Pre-release:** py-pnet goes to PyPI as an alpha after E01 and as a second pre-release after E02, to get feedback on the API early. The v1 scope stays full parity.

**Licence:** `MIT OR Apache-2.0`, the same as pnet.

## Invariants

- **INV-1 — No panics:** IF input bytes, field values or payload sizes are invalid, THEN py-pnet shall raise a documented Python exception.
- **INV-2 — Interpreter stays live:** py-pnet shall release the GIL during every blocking channel operation.
- **INV-3 — Interruptible waits:** IF the user presses Ctrl-C during a blocking receive on the main thread, THEN py-pnet shall raise `KeyboardInterrupt` within 1 second.
- **INV-4 — Memory safety:** py-pnet shall keep every packet object valid after its channel receives another packet or closes.
- **INV-5 — Permission errors:** IF the operating system denies raw network access, THEN py-pnet shall raise `PermissionError`.
- **INV-6 — Typed API:** py-pnet shall ship a type stub for every public name.
- **INV-7 — Unprivileged packets:** py-pnet shall parse and build packets without elevated privileges.

INV-1 to INV-4 answer behaviour found in pnet 0.35.0:

- `set_payload` panics when the payload exceeds the buffer.
- The transport iterators call `unwrap()` on received packets, so a short packet panics.
- Datalink reads wait indefinitely unless a timeout is set.
- Datalink reads return a slice borrowed from a buffer that the next read reuses.

## Shared nouns and seams

| Noun | What it is | States | Record held by |
|---|---|---|---|
| Packet | One protocol unit with typed fields and a payload | — | py-pnet |
| Packet type | The Python class for one pnet packet | — | pnet defines the fields |
| Interface | A network device: name, index, MAC, IPs, flags | up, down | Operating system |
| MAC address | A 48-bit link-layer address value | — | py-pnet |
| Datalink channel | Sends and receives link-layer frames on one interface | open, closed | Operating system |
| Transport channel | Sends and receives packets for one IP protocol | open, closed | Operating system |
| Capture file | Packets with their times, saved as `.pcap` or `.pcapng` | whole, cut off | The program that wrote it |

```mermaid
flowchart LR
  U[Python program] -->|packets, channel calls| P[py-pnet]
  P -->|Rust calls| N[pnet 0.35]
  N -->|AF_PACKET, raw sockets| L[Linux kernel]
  N -->|BPF, raw sockets| M[macOS kernel]
  P -->|wheels| Y[PyPI]
```

| Seam | What crosses | Other side owned by |
|---|---|---|
| pnet crate | Packet layouts, channel calls | libpnet project |
| PyO3 and maturin | Python objects, wheel builds | PyO3 project |
| PyPI | Releases of `py-pnet` | PyPI; the maintainer controls the project |
| Capture files | Packets from and for tcpdump and Wireshark | The Tcpdump Group and the IETF drafts of both formats |

## Journeys

[ASSUMPTION: all journeys are proposed, not told by a user.]

- **UJ-1 — Inspect traffic:** Ana debugs a device. Ana lists interfaces (E02), opens a datalink channel (E02), iterates over frames and reads their TCP fields (E01). Ana presses Ctrl-C and the channel closes.
- **UJ-2 — Resolve a neighbour:** Ben needs the MAC for an IP address. Ben builds an ARP request with keyword arguments (E01), sends it on an interface and reads the reply (E02).
- **UJ-3 — Ping from a script:** Chen checks a host. Chen builds an ICMP echo request (E01), sends it through a transport channel and waits for a reply with a timeout (E03).
- **UJ-4 — Look into a capture:** Dana gets a file from a colleague. Dana loops over its packets, parses them (E01) and saves those of one connection to a new file for Wireshark (E06).

Each user first installs a wheel without Rust (E05).

## Capabilities Matrix

| ID | Capability | Owning Epics | OKRs Moved |
|---|---|---|---|
| **CAP-1** | Parse and build packets | E01, E04 | OKR-1, OKR-3 |
| **CAP-2** | List interfaces; capture and send link-layer frames | E02 | OKR-1 |
| **CAP-3** | Send and receive over raw IP transports | E03 | OKR-1 |
| **CAP-4** | Install from PyPI without a compiler | E05 | OKR-2 |
| **CAP-5** | Read and write capture files | E06 | — |

```mermaid
flowchart LR
  E01[E01 Core packets] --> E02[E02 Datalink]
  E01 --> E03[E03 Transport]
  E02 -->|wait loop| E03
  E01 --> E04[E04 Remaining packets]
  E02 --> E05[E05 Release]
  E03 --> E05
  E04 --> E05
  E05 -->|1.0.0| E06[E06 Capture files]
```

## Epic map

### E01: Parse and build core packets

Owns part of CAP-1; moves OKR-1 and OKR-3. A developer parses and builds the 15 everyday packet types without root. It sets the packet API pattern that every later epic copies, and starts CI on Linux and macOS.
**Check:** a TCP/IPv4/Ethernet frame built from keyword arguments parses back to the same values.
**Needs:** nothing.

Saved for this epic:

- Types: Ethernet, VLAN, ARP, IPv4 and its options, IPv6, TCP and its options, UDP, ICMP with its 4 message types, and the ICMPv6 header.
- `Cargo.toml` builds for Python 3.9 (`abi3-py39`) but `pyproject.toml` requires 3.12. Align them.
- Add both licence files and the licence metadata.

### E02: Capture and send on an interface

Owns CAP-2; moves OKR-1. A developer lists interfaces, then receives and sends frames through a context-managed, iterable channel.
It ends with the pre-release on PyPI.
**Check:** a script captures a frame that it sent, on Linux and on macOS, using the pre-release installed from PyPI.
**Needs:** the packet API from E01.

Saved for this epic: Linux fanout, cooked mode, timeouts, buffer sizes and promiscuous mode.

### E03: Send and receive over raw transports

Owns CAP-3; moves OKR-1. A developer exchanges ICMP, ICMPv6, TCP, UDP or whole IPv4 packets without handling Ethernet.
**Check:** a script pings localhost and gets a typed reply.
**Needs:** the packet API from E01 and the wait loop from E02.

Saved for this epic: TTL and ECN settings; the macOS IPv4 length differences that pnet corrects on receive.

### E04: Cover the remaining packet types

Completes CAP-1; moves OKR-1. A developer parses and builds the other 21 types.
**Check:** the coverage test reports 36 of 36.
**Needs:** the packet API from E01.

Saved for this epic: ICMPv6 echo and neighbour discovery (8 types), IPv6 extension headers (3), DNS (3), DHCP, GRE, VXLAN, flow control, SLL, SLL2 and USBPcap.

### E05: Release v1 to PyPI

Owns CAP-4; moves OKR-2, and keeps OKR-3 at 20× or more. A developer installs a beta, and later 1.0, from PyPI, follows a documented example, and knows what stays the same after 1.0. The maintainer decides when each of them is published.
**Check:** the install job passes on a clean machine for every v1 platform, and the channels of the published package work on a real network.
**Needs:** E02, E03 and E04.

Saved for this epic: what would be expensive to change after 1.0, such as how a parsed packet ends; permission setup guidance for each platform; helpful errors; and the promise about later versions.

### E06: Read and write capture files

Owns CAP-5; moves no OKR, because it goes beyond pnet, which reads such files only through its optional `pcap` backend and without times. A developer loops over the packets of a `.pcap` or `.pcapng` file with their exact times, and saves what a channel receives to a `.pcap` file.
**Check:** a loop over files from tcpdump and Wireshark gives the same packets as scapy, and tcpdump reads a file that py-pnet wrote.
**Needs:** the packet API from E01, the channels from E02 and E03 for saving, and the release of 1.0.0 (E05).

Saved for this epic: files that are cut off, huge stated lengths, both byte orders, and the two example scripts, which take the format apart by hand today.

**Start with E01.** Its API pattern is repeated 36 times, so a mistake there costs the most. E04 can then run in parallel with E02. E03 can join once E02 has built the shared wait loop (AD-6).

## Deferred decisions and risks

No question is open. The [architecture spine](../arch-spine-python-bindings/arch-spine-python-bindings.md) settled the last two:

| ID | Question | Decision |
|---|---|---|
| **OQ-2** | How to write the 36 bindings | One shared Rust macro (AD-2) |
| **OQ-3** | Immutable or editable packets | Immutable (AD-3) |

| Risk | Response |
|---|---|
| pnet's last crate release was in May 2024, so upstream fixes may be slow | Guard against known panics in py-pnet (INV-1). Decide on a fork only if a blocker appears. |
| Channel tests need elevated privileges | Run them in a separate privileged CI job on both platforms. |
| Conversion between Rust and Python cancels the speed gain | Benchmark in E01, before the pattern is copied. |
