---
title: "Architecture spine: Python bindings for pnet"
template: arch-spine
version: 1.5.0
status: final
created: 2026-12-27
updated: 2026-12-29
sources:
  - ../prd-python-bindings/prd-python-bindings.md
  - https://github.com/libpnet/libpnet/tree/v0.35.0
  - https://github.com/PyO3/pyo3/blob/main/CHANGELOG.md
---

# Architecture spine: Python bindings for pnet

## Table of Contents

- [Context and inherited invariants](#context-and-inherited-invariants)
- [Coupling radar](#coupling-radar)
- [Design paradigm and boundaries](#design-paradigm-and-boundaries)
- [Invariants and decisions](#invariants-and-decisions)
- [Consistency conventions](#consistency-conventions)
- [Stack](#stack)
- [Structural seed and operations](#structural-seed-and-operations)
- [Contract index](#contract-index)
- [Capability map](#capability-map)
- [Explicitly deferred decisions](#explicitly-deferred-decisions)
- [Open questions](#open-questions)

## Context and inherited invariants

This spine serves the [PRD](../prd-python-bindings/prd-python-bindings.md). Its bounds are parity (OKR-1, 100% to ship), install without Rust (OKR-2, 100% of the v1 matrix to ship) and speed against scapy (OKR-3, 5× to ship, 20× good). INV-1 to INV-7 bind every epic. The repository is an unmodified maturin scaffold, so no convention needs ratifying.

A throwaway spike on macOS arm64 tested the main mechanisms on 2026-12-27. Linux and privileged channels are untested.

| Question | Result |
|---|---|
| Can one macro define packet classes? | Yes, for Ethernet, IPv4 and TCP |
| Speed (OKR-3) | 0.39 µs against 31.2 µs for scapy: 81× |
| Can malformed bytes make pnet panic? | Yes: 11 of 25 fuzzed types panicked in debug builds, 6 in release |
| Can Ctrl-C end a wait? | Yes, 19 ms after the signal, using the 100 ms loop in AD-6 on a sleep |
| Are stubs generated from the binary? | Yes, with `maturin develop --generate-stubs` |

## Coupling radar

| Signal | From | Settled by |
|---|---|---|
| Timeouts apply to both channel families | E02, E03 | AD-6 |
| Received bytes become packets | E02, E03 | AD-3, AD-7 |
| ICMPv6 header in E01, its messages in E04 | E01, E04 | AD-2 |
| Python 3.9 and 3.12 floors disagree | E01, E05 | AD-10 |
| Privileged tests | E02, E03 | [Structural seed](#structural-seed-and-operations) |

## Design paradigm and boundaries

A thin Rust core with a Python facade. The core does all work on bytes and sockets. The facade holds names, constants and documentation.

```mermaid
flowchart TD
  U[User code] --> F[pnet: packet, datalink, transport]
  F --> C[pnet._core]
  C --> CH[Rust: channels]
  C --> PK[Rust: packets]
  CH --> S[Rust: support - guard, errors, addresses]
  PK --> S
  CH --> N[pnet]
  PK --> N
```

- Packets never depend on channels.
- Channels handle bytes. They do not choose a packet type for the user.
- pnet types never appear in the Python API.

## Invariants and decisions

### AD-1 — Private core, public facade

- **Binds:** all
- **Prevents:** users importing names that later move.
- **Rule:** `pnet._core` shall stay private. Public names shall live in `pnet.packet`, `pnet.datalink` and `pnet.transport`.

### AD-2 — One macro declares every packet

- **Binds:** E01, E04
- **Prevents:** 36 handwritten classes that drift apart.
- **Rule:** Each packet type shall be one declaration of a shared `macro_rules!` macro. The macro shall generate parsing, building, getters, `replace`, equality, hash and `repr`. An epic that needs new behaviour shall extend the macro, not bypass it.
- **Why:** It settles OQ-2. Generating code from pnet's source would add a second toolchain for a crate that last released in May 2024.

### AD-3 — Packets are immutable and own their bytes

- **Binds:** all
- **Prevents:** views into a channel buffer that the next read overwrites (INV-4).
- **Rule:** A packet shall own a private copy of its bytes. Getters shall decode on access. `replace(**fields)` shall return a new packet.
- **Why:** The maintainer chose it (OQ-3). Including the copies, the spike passes the 20× bound of OKR-3.

### AD-4 — Fill what is knowable

- **Binds:** E01, E04
- **Prevents:** each packet type choosing its own defaults.
- **Rule:**
  - The builder shall compute omitted lengths.
  - The builder shall compute omitted checksums that need only the packet itself.
  - `with_checksum(source, destination)` shall set checksums that need IP addresses.
  - The builder shall keep every value that the caller passes, even a wrong one.
  - `None` shall ask for a computed length or checksum. If a checksum needs IP addresses that the packet does not know, the call shall raise `PacketError`.
  - `replace` shall recompute a length or checksum unless the caller passed it to the builder or to `replace`.
  - Parsed packets shall count every field as passed by the caller, so `replace` changes only what it names.
- **Why:** The maintainer chose it.

### AD-5 — Contain every pnet panic

- **Binds:** all
- **Prevents:** remote bytes ending a program (INV-1).
- **Rule:**
  - Every call into pnet packet code shall run inside one shared guard that turns a panic into `PacketError`.
  - The guard shall keep the panic message off stderr.
  - Builders shall check sizes and ranges first, so the guard is only a backstop.
  - The release profile shall keep `panic = "unwind"`.
  - The release profile shall enable `overflow-checks` for `pnet_packet`.
- **Why:** Four neighbour-discovery message types and their option type panicked in debug builds but not in release builds. pnet multiplies an 8-bit length by 8, which wraps silently in release and gives wrong data.

### AD-6 — One wait loop

- **Binds:** E02, E03
- **Prevents:** channels that ignore Ctrl-C, freeze other threads or treat timeouts differently (INV-2, INV-3).
- **Rule:**
  - Every blocking receive and send shall use one shared loop that waits at most 100 ms per step with the GIL released.
  - Between steps the loop shall check signals, the caller's deadline and whether the channel closed.
  - The loop shall retry when the system call is interrupted.
  - The loop shall wait for a receiver that another thread holds in the same 100 ms steps.
  - A thread shall hold the receiver or sender only during a step, never while Python code runs. A signal handler can then close the channel that its own thread waits for.
  - `close` shall return after the file is released.
  - Sending and receiving shall use separate locks.
- **Why:** pnet fixes the datalink timeout when the channel opens, so py-pnet must keep the caller's timeout itself. pnet's sending has no time limit by default.
- **Interface:** [The wait loop](#the-wait-loop)

### AD-7 — Transport receives bytes, not pnet packets

- **Binds:** E03
- **Prevents:** a short packet from the network causing a panic inside pnet's iterators, and wrong IPv4 headers on macOS.
- **Rule:** The transport receiver shall not use pnet's iterators or its iterator macro. It shall receive with `pnet_sys::recv_from` on the channel's socket, correct the IPv4 header fields that macOS changes, and return bytes.
- **Why:** pnet's macro takes the size of its buffer for the size of the packet on macOS. A recorded reply lost 20 of its 26 payload bytes that way.

### AD-8 — One exception vocabulary

- **Binds:** all
- **Prevents:** each epic inventing errors.
- **Rule:**

| Condition | Exception |
|---|---|
| Bytes cannot be parsed, or a packet cannot be built | `PacketError`, a `ValueError` |
| Wrong argument type | `TypeError` |
| Timeout passed | `TimeoutError` |
| Channel already closed | `ChannelClosedError`, an `OSError` |
| Raw access denied | `PermissionError` (INV-5) |
| An option or a kind of frame that the operating system doesn't support | `NotImplementedError` that names it |
| Any other system failure | `OSError` with its `errno` |

- **How:** `os_error` in `src/channels/errors.rs` converts system errors, because PyO3's own conversion drops the `errno`. `ChannelClosedError` is defined in Python, because PyO3 0.30 crashes when it frees an object of a Rust class that extends `OSError`.

### AD-9 — Generated stubs, checked in

- **Binds:** all
- **Prevents:** stubs that disagree with the binary (INV-6).
- **Rule:** maturin shall generate the `_core` stub from the binary. CI shall fail when the committed stub differs. The facade shall carry inline annotations.

### AD-10 — One wheel per platform

- **Binds:** E01, E05
- **Prevents:** a build for every Python version.
- **Rule:** The build shall use `abi3-py312` to match `requires-python`. It covers Python 3.12 and later (OKR-2).

### AD-11 — Parity is checked against pnet's source

- **Binds:** E01 to E04
- **Prevents:** "full parity" resting on memory (OKR-1).
- **Rule:** The repository shall hold an inventory of pnet's packet types, fields, constants, checksum helpers and channel options, extracted by script from the pinned release. A test shall compare the Python API with it. Each inventory entry shall be marked bound, pending with its epic, or excluded with a reason.

### AD-12 — DNS does not follow pnet

- **Binds:** E04
- **Prevents:** wrong DNS records without an error.
- **Rule:**
  - pnet shall decode and set only the 12-byte header of a DNS message, without the operation code and the response code.
  - py-pnet shall find the names, the questions, the records and the section boundaries itself. It shall read each section by its own count.
  - Records from a parsed message shall have every name written out, including compressed names inside the data of the types that may have them (RFC 3597, section 4, and RFC 6762, section 18.14).
  - IF a pointer in a name does not go back, or a name needs more than 128 jumps or has more than 255 bytes, THEN reading it shall raise `PacketError`.
  - Codes that pnet does not know shall stay plain numbers.
  - The documentation of the class shall state the difference.
- **Why:** pnet 0.35.0 reads all four sections with the number of questions, and expects every record name to be a pointer. An answer with 1 question and 3 records comes back as 1 answer, 1 authority and 1 additional record. Uncompressed names and unknown codes make it panic. The [samples](../tickets/epic-remaining-packets/pnet-findings.md) show each case. The maintainer chose this over wrong records and over leaving DNS out.

### AD-13 — On Linux, py-pnet receives frames itself

- **Binds:** E02
- **Prevents:** received frames without their VLAN tag, which Linux takes out and reports separately.
- **Rule:** py-pnet shall open the packet socket and ask for the VLAN tag. pnet shall bind the socket, set its options, send on it and close it. py-pnet shall receive with `recvmsg` on that socket and put the tag back.
- **Why:** pnet's receiver doesn't ask for the tag, and a test in CI lost it. With the socket at hand, timeouts are exact, and an interface that goes down reports the system's own error.
- **On macOS**, pnet hides the file that it opens, so pnet receives there. py-pnet looks at the interface through a short-lived file of its own before pnet opens the channel, and corrects the header of each frame afterwards.

### AD-14 — A parsed packet ends where it says

- **Binds:** E01, E04, E05
- **Prevents:** packets that look the same but differ in bytes that no field shows, such as Ethernet padding.
- **Rule:**
  - `parse` shall leave out the bytes after the end that the packet itself states. They are still in the bytes that the caller parsed.
  - A stated size shall count only if it ends after the header and not after the data. Otherwise `parse` shall keep every byte, and `payload` or `data` shall show them. `ARP` is the exception, because it has no such field: if its lengths can't be right, only `bytes(packet)` has the bytes after the addresses.
  - A type states its end through a length for the whole packet, or because all of its parts have a known size. These are `ARP`, `IPv4`, `IPv4Option`, `IPv6`, `TCPOption`, `UDP`, `NDPOption`, `DNSQuery`, `DNSResponse` and `USBPcap`.
  - Every other type shall keep all bytes and show them in a field.
  - Building shall keep every byte that the caller passes, also with a wrong length (AD-4). `replace` shall do the same if the call names the length, and otherwise follow AD-17.
- **Why:** The maintainer chose it on 2026-12-29. It replaces E01-REQ-06, "Same bytes back". Before, an acknowledgement from a frame of 60 bytes was not equal to the same packet without padding, although both had the same `repr`.
- **Changed with it:** `data` of an option with an impossible length, such as 0, was empty. Now it has all bytes. So has `payload` of an `IPv4` or `IPv6` packet with a length of 0.
- **`USBPcap`:** no layer around it has the bytes that it leaves out. Its `payload` always ended at `data_length`, so they were in no field before.
- **Lengths of 0:**
  - `IPv4` and `UDP`: 0 is smaller than the header, so it can't be right. Computers write it into packets that are too large for the field or that the network card still splits (for `UDP`, RFC 2675 says so). All bytes stay.
  - `IPv6`: 0 has the same use, but it is also right for a packet without a payload. A packet without a payload has the next header 59, "no next header" (RFC 8200, section 4.7), so only then 0 counts. The size in a jumbo payload option isn't read: such a packet has more than 65535 bytes, and Ethernet fills up only small frames.
- **Types that look as if they state their end, but don't:**
  - `Ethernet` and `VLAN`: in the old IEEE 802.3 format, a small number in place of the EtherType is the size of the payload. But `payload` is documented to include padding.
  - `FlowControl`: a pause request has a fixed size. Requests with other opcodes have more fields, and `payload` shows them.
  - `DNS`: its counts say where the last record ends, and `payload` is the field for the bytes after it. They are inside the UDP datagram, so they aren't padding.
  - `DHCP`: option 255 ends the options, but py-pnet doesn't decode them.
  - `IPv6Extension`, `IPv6Routing`, `GRE` and `TCP`: they state the size of their header only.

### AD-15 — Copies are the original, pickles are checked

- **Binds:** E01, E04, E05
- **Prevents:** copies on which `replace` computes other fields than on the original, and pickles that create packets that can't exist.
- **Rule:**
  - `copy.copy` and `copy.deepcopy` shall return the same object, because no value ever changes (AD-3).
  - A pickle of a parsed packet shall hold its bytes only, and loading shall parse them.
  - A pickle of a built or edited packet shall also hold its recipe: the size of the variable part of the header, the computed fields, the addresses of the checksum, and whether the header is cut off. A new part of `Recipe` shall go into the pickle, and `load` in `src/packets/build.rs` shall check it.
  - Loading shall compute the computed fields again and compare the result with the bytes. It shall refuse pieces that can't belong together, with one `PacketError`. A type with a variable part tells which sizes are possible, in `accepts_extension` and `has_possible_parts`.
  - Pickles shall refer to functions of `pnet._core`, not to `getattr`, and hold addresses as text. So a program that limits what its pickles may use needs to allow only names from pnet. This is true from protocol 4 on, which every supported version of Python uses or exceeds by default. In older protocols, Python needs names of its own: `_codecs.encode` for bytes, and for `Fanout` either `copyreg.__newobj_ex__` or `functools.partial` and `getattr`.
  - Harmless pieces may pass although no call produces them: a DNS section that was built can have a computed count that is possible for its size but wrong, and a TCP header that is cut off can have a computed checksum without addresses. `replace` keeps the wrong count until the section or its count is replaced. Such a TCP header behaves like a parsed one.
  - Only the same version of py-pnet has to read a pickle.
- **Why:** The maintainer asked for copies in the beta on 2026-12-29. Bytes alone aren't enough: a length that was passed on purpose would hide where the options end, and `replace` would no longer know what to compute.

### AD-16 — Every number of a field has a member

- **Binds:** E01, E04, E05
- **Prevents:** programs that stop at a number from the network that pnet has no name for.
- **Rule:**
  - Every number type except the flags shall inherit from `Number` in `src/pnet/_constants.py` and state the bits of its field. A test compares them with the range that the field accepts.
  - A number that fits but has no name shall give a member with the name `UNKNOWN_` and the number. Any other value shall raise `ValueError`.
  - Iteration, `len` and `in` shall consider only named numbers, in every version of Python. Python 3.12 needs a metaclass for `in`, because it looks the number up there.
  - Packets shall still return plain `int`.
- **Why:** `ICMPv6Type(143)` raised a `ValueError`, although the guide recommends this call to get a name. A lookup function next to each enum would be one more thing to know, and type checkers understand the call already.
- **Not chosen:** the same object for the same number. It would need a table that grows with what arrives from the network. `==` and `hash` work without it.

### AD-17 — New content fits the stated length

- **Binds:** E01, E04, E05
- **Prevents:** packets that lose a part without a warning when somebody parses them, or whose parts are taken for something else.
- **Rule:**
  - IF a call of `replace` passes content that doesn't fit a length, and the length is neither computed nor named in the call, THEN `replace` shall raise a `PacketError`. It shall say how much fits, and name the length and the fields to pass as `None`.
  - A payload fits if it isn't longer than the length says. A shorter one only looks cut off.
  - Everything else fits if computing the length would give the same number, because the next part starts where the length says. `replace` shall then fill it up with zeros as building does, but never further. The address of `SLL` and `SLL2` has room for only 8 bytes, so a larger length needs just these 8.
  - Content that stays the same is not new. So the content of a packet that was cut off can be passed again.
  - Each type shall name its lengths in `Build::LENGTH` and `Build::HEADER_LENGTH`, and say in `Build::IN_LIST` whether another packet of its type can follow. A length that isn't the size of a payload or of the variable part of a header shall use `Draft::limit`: the counts of `DNS` and the address lengths of `SLL` and `SLL2`.
  - A length that says "unknown" (AD-14) is no limit. One that would end inside the header only because the header grows is a limit.
  - Fields without new content shall never raise this error, even if the length is wrong already. New options that push the payload beyond `total_length` of `IPv4` count as new content. Fewer options leave `total_length` too large. That is no error, like a shorter payload, but if the options raise the error, it names `total_length` too.
  - Building shall accept every length (AD-4).
- **Covered:** the payload of `IPv4`, `IPv6`, `UDP` and `USBPcap`; the options of `IPv4`, `TCP` and `IPv6Extension`, the data of `IPv6Routing` and the `header_payload` of `USBPcap`; the data of `IPv4Option`, `TCPOption`, `NDPOption` and `DNSResponse`; the four sections of `DNS`; the address of `SLL` and `SLL2`.
- **Not covered:** The addresses of `ARP` and the `chaddr` of `DHCP` have a fixed size, and py-pnet reads them at fixed places, whatever `hw_addr_len`, `proto_addr_len` and `hlen` say. The name in `DNSQuery` states its own end. `Ethernet` and `VLAN` can hold a length up to 1500 in `ethertype`, but pnet treats it as a protocol, nothing computes it, and `parse` keeps all bytes. The payload of `DNS` ends nowhere.
- **Why:** The maintainer chose it on 2026-12-29. Since AD-14, `parse` leaves out what lies beyond the stated length, so the end of a longer payload disappeared without a warning. On the same day, the maintainer added content that is shorter than stated: with fewer options, the payload was read as options, and in a list of options, the next one was swallowed.
- **Not chosen:** computing the length again without being asked. A parsed packet counts as passed by the caller (AD-4), and a test of other software may need the old length. Filling up new content with zeros to the stated length: an error is clearer than bytes that nobody passed.

## Consistency conventions

| Concern | Convention |
|---|---|
| Class names | Protocol spelling: `Ethernet`, `IPv4`, `TCP`, `ICMPv6`. Messages carry their protocol: `ICMPEchoRequest`, `ICMPv6EchoRequest`. |
| Field names | pnet's names. Misspellings are corrected and the pnet name is noted in the inventory. |
| Parse and serialise | `TCP.parse(data)` and `bytes(packet)`. `len(packet)` is the size in bytes. A parsed packet ends where it says (AD-14). |
| Build | Keyword-only arguments, named like the fields |
| Payload | Always `bytes` when read. Builders accept `bytes` or a packet. The user parses the next layer. |
| Numbers | Plain `int`. A 1-bit field is a `bool`. |
| Constants | `IntEnum` or `IntFlag` in the facade, for example `TCPFlags.SYN`. Getters return `int`, so unknown values stay valid. Looking one up gives a member without a real name (AD-16). |
| Optional fields | `None` when absent, such as a GRE key |
| Addresses | `ipaddress` objects; `MACAddress` for link-layer addresses. Arguments also accept strings. |
| Repeated items | Tuples of packets, such as TCP options |
| Channels | `open_channel(...)` in each channel module; context manager; `send`, `receive(timeout=None)`, `close`; iterable until closed |
| Timeouts | Seconds as `float`; `None` waits without limit |
| Logging | None. Failures are exceptions. |

## Stack

Versions checked on crates.io, PyPI and endoflife.date on 2026-12-27.

| Name | Version |
|---|---|
| pnet | 0.35.0, pinned exactly |
| pnet_sys | 0.35.0, always the same as pnet, which does not re-export it. E03 receives with it (AD-7) |
| libc | 0.2, the release that pnet uses. A direct dependency since E03 S1 |
| PyO3 | 0.30.1, with `abi3-py312` and `experimental-inspect`; the scaffold has 0.27 |
| maturin | 1.17 or later, below 2 |
| Rust | Stable, edition 2024, minimum 1.85 as PyO3 requires |
| Python | 3.12 to 3.15 |
| Tools | uv, pytest, hypothesis, mypy, ruff, clippy, rustfmt |

## Structural seed and operations

```text
Cargo.toml  pyproject.toml  LICENSE-MIT  LICENSE-APACHE
src/lib.rs            module definition only
src/support/          guard, errors, address conversion
src/packets/          the macro, then one file per protocol
src/channels/         wait loop, datalink, transport
src/pnet/          facade, constants, _core.pyi, py.typed
parity/               inventory and its extraction script
tests/packets/        no privileges
tests/channels/       marked "privileged"
benchmarks/           scapy comparison
```

| CI gate | Runs on | Proves |
|---|---|---|
| Lint, types, stub diff | Every change | INV-6 |
| Packet and round-trip tests | Linux on every change, macOS after each merge to `main`, as a normal user | INV-7 |
| Property tests with random bytes and random `replace` calls, for every packet type | Every change | INV-1 |
| Parity test | Every change | OKR-1 |
| Wait loop, with an embedded Python and a real socket | Linux on every change, macOS after each merge to `main`, as a normal user | INV-2, INV-3 |
| Privileged channel tests, under `sudo` | Linux on every change, in a network of its own. macOS after each merge to `main` and on pull requests that change channel code, never as a required check. | INV-2 to INV-5 |
| Speed benchmark | Every release | OKR-3, held at 5× |
| Wheel install on a clean machine | Every release | OKR-2 |

- **Releases:** GitHub Actions publishes to PyPI through trusted publishing, so no token is stored. release-please collects Conventional Commits on `main` in a release pull request. Merging it creates the tag and the GitHub release, and starts the upload. The first is the alpha 0.2.0a1 at the end of E01, then a pre-release ends E02.
- **Cost:** none expected while the repository is public on GitHub.
- **Telemetry:** the library collects none.

## Contract index

| Contract | Status | Owning epic | Canonical path |
|---|---|---|---|
| Packet macro and packet API | Built | E01 | `src/packets/` |
| Guard and exceptions | Built | E01 | `src/support/` |
| Parity inventory | Built | E01 | `parity/` |
| Wait loop | Built | E02 | `src/channels/wait.rs` |
| Channel API | Built | E02 | `src/channels/` |

**E03 needs E02's wait loop.** It is the first story of E02, so both can run in parallel after it.

### The wait loop

`src/channels/wait.rs` holds everything that waits. A channel is a Python class with one `Direction` for its receiver and one for its sender:

```rust
Direction::new(handle) -> Direction<T>              // T: Send
direction.wait(py, timeout, step) -> PyResult<R>    // timeout: Option<f64>, as Python passes it
direction.close(py)                                 // returns when the handle is dropped
direction.is_closed() -> bool
```

`step` is `FnMut(&mut T, Duration) -> io::Result<Option<R>>`. It runs without the GIL, and `wait` repeats it until it returns a value:

| `step` returns | `wait` does |
|---|---|
| `Ok(Some(value))` | Returns the value |
| `Ok(None)`: nothing happened in the given time | Checks signals, `close` and the timeout, then goes on |
| `Err` with the kind `Interrupted` | The same |
| Any other `Err` | Raises `OSError` with its `errno`; the channel stays open |
| A panic | Raises `PacketError`; the channel stays open |

Rules for a step:

- It never blocks for longer than the duration that it gets. That is 100 ms at most, and zero for `timeout=0`. `ready(file, events, limit)` in the same file waits that long for a file.
- It reports its own timeout as `Ok(None)`. pnet's `TimedOut` and the system's `WouldBlock` would otherwise be raised.
- It copies received bytes out of pnet's buffer (AD-3).

```rust
fn receive(&self, py: Python<'_>, timeout: Option<f64>) -> PyResult<Vec<u8>> {
    self.receiver.wait(py, timeout, |socket, limit| read(socket, limit))
}
```

The tests in the same file use a real socket pair in place of a channel. `src/channels/testing.rs` starts Python for them; tests with signals run on its main thread through `attach_main`.

## Capability map

| Epic | Location | Governed by |
|---|---|---|
| E01 Core packets | `src/packets/`, `src/support/`, `parity/` | AD-1 to AD-5, AD-8 to AD-11, AD-14 to AD-16 |
| E02 Datalink | `src/channels/` | AD-1, AD-3, AD-5, AD-6, AD-8, AD-9, AD-11, AD-13 |
| E03 Transport | `src/channels/` | AD-1, AD-3, AD-5 to AD-9, AD-11 |
| E04 Remaining packets | `src/packets/` | AD-2 to AD-5, AD-8, AD-9, AD-11, AD-12, AD-14 to AD-16 |
| E05 Release | CI and packaging, `src/packets/`, `src/channels/` | AD-10, AD-14 to AD-16 |

## Explicitly deferred decisions

| Decision | Owner | Revisit when |
|---|---|---|
| Exact macro syntax and how it stores caller-set fields (AD-4) | E01 | First story |
| CI runner images and oldest supported Linux and macOS | E01 | CI is set up |
| Free-threaded wheels through `abi3t` | After v1 | A user asks |

## Open questions

None.
