---
title: "Architecture spine: Python bindings for pnet"
template: arch-spine
version: 1.7.3
status: final
created: 2026-12-27
updated: 2026-12-29
sources:
  - ../prd-python-bindings/prd-python-bindings.md
  - https://github.com/libpnet/libpnet/tree/v0.35.0
  - https://github.com/PyO3/pyo3/blob/main/CHANGELOG.md
  - https://www.ietf.org/archive/id/draft-ietf-opsawg-pcap-09.txt
  - https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-06.txt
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
| Received bytes go into a capture file, and come back out of one | E02, E03, E06 | AD-19, AD-20 |

## Design paradigm and boundaries

A thin Rust core with a Python facade. The core does all work on bytes and sockets. The facade holds names, constants and documentation.

```mermaid
flowchart TD
  U[User code] --> F[pnet: packet, datalink, transport, pcap]
  F --> C[pnet._core]
  C --> CH[Rust: channels]
  C --> PK[Rust: packets]
  C --> CA[Rust: captures]
  CH --> S[Rust: support - guard, errors, addresses]
  PK --> S
  CA --> S
  CA --> PF[Python's files]
  CH --> N[pnet]
  PK --> N
```

- Packets never depend on channels, and neither of them on captures.
- Channels and captures handle bytes. They do not choose a packet type for the user.
- pnet types never appear in the Python API.

## Invariants and decisions

### AD-1 — Private core, public facade

- **Binds:** all
- **Prevents:** users importing names that later move.
- **Rule:** `pnet._core` shall stay private. Public names shall live in `pnet.packet`, `pnet.datalink`, `pnet.transport` and `pnet.pcap`.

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
| A capture file ends inside a packet, a block or its header | `EOFError` (AD-19) |
| A capture reader or writer is closed, or the file of the writer raised an error before | `ValueError`, like Python's own files |
| A capture reader is in use by another thread, or the same thread calls a writer again while it writes | `RuntimeError` (AD-19, AD-20) |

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

### AD-18 — Capture files are read in Rust, through Python's files

- **Binds:** E06
- **Prevents:** a second way to open files, a dependency that decides which files are readable, and a reader that is slower than the parsing.
- **Rule:**
  - py-pnet shall read and write the formats with its own code in `src/captures/`.
  - It shall reach every file through a Python file object. It shall open a path with Python's `open`, so names, errors and permissions are those of Python. It shall refuse a path as `bytes`, because that is nearly always the contents of a file, and point to `io.BytesIO`.
  - The reader shall ask for up to 64 KiB at a time and take what it gets, with `read1` if the object has it. So a packet from a pipe isn't held back. IF `read1` returns nothing, THEN the reader shall ask again with `read(1)`: on a non-blocking file, `read1` returns `b""` for "no data yet" and for the end, and only `read` tells them apart (tested with Python 3.12 to 3.15). A byte that `read(1)` returns belongs to the data.
  - The writer shall pass each packet to the file in one call, together with its header. After an error of the file, `write` and `flush` shall raise a `ValueError`, and `close` shall write nothing more itself: a part of a packet or of the header can be in the file, and everything after it would be unreadable. An error is every exception that comes out of a call to the file, also `KeyboardInterrupt`. `close` passes on an error of the file too. Both are closed afterwards, and another `close` does nothing.
  - py-pnet shall close only a file that it opened.
- **Why Rust:** a spike on macOS arm64 read packets of 514 bytes from a file of 500,000. The version in Rust took 87 ns for each, the same reader in Python 390 ns, and scapy's `RawPcapReader` 457 ns. With Ethernet, IPv4 and TCP parsed, it was 424 against 772 ns.
- **Why no crate:** `pcap-file` 3.0.0 is the best of them. It allows Rust 1.85, and its MIT licence fits. A buffer that is large enough and its functions for raw packets can read what its normal ones refuse. But it doesn't fit our rules (tested, or read in its code):
  - The size of its buffer has to be chosen when opening, and is reserved at once. A reader that takes 128 MiB for one packet would always need them.
  - A packet above the buffer and a missing end give the same error, so a good file can look cut off.
  - An unknown block has to fit into the buffer, although we only want to skip it.
  - It doesn't separate the upper bits of the link type field, so Ethernet with a stated checksum has an unknown link type.
  - It brings 7 more crates into the build.
  - `pcap-parser` 0.17.0 needs `nom` and leaves the blocks and times to the caller. What py-pnet needs from the formats is small: two headers, and 5 kinds of blocks.

### AD-19 — A captured packet is `bytes` with exact numbers

- **Binds:** E06
- **Prevents:** times that lose digits, packets read as the wrong type, scripts that take a damaged file for a complete one, and a second kind of result that channels could never return.
- **Rule:**
  - `CapturedPacket` shall be a subclass of `bytes` with `time_ns`, `link_type` and `original_length`. None of them can be set later (AD-3). Its constructor takes only keywords after the bytes, and has no default for the time and the link type. It refuses numbers that no file can hold, and an original size below that of the packet, which only a file can state.
  - `copy` returns the same object, and a pickle refers to a function of pnet (AD-15). The class needs its own methods for both, because Python's own way calls the constructor without keywords.
  - It compares like `bytes`, so two packets with the same bytes are equal even if their times differ. The documentation shall say so.
  - `time_ns` shall be an `int`, like `time.time_ns()`. There shall be no time as a float. A packet without a time in the file has `None`.
  - Only channels whose bytes start with an Ethernet header may return this class later without being asked. The others, such as transport channels and those with `ethertype`, keep plain `bytes` or get an argument for it. Otherwise a script that writes their bytes as `RAW` would fail when they start to say `IPV4`.
  - The link type shall be on each packet, because a `.pcapng` file can mix them. It is a plain `int`, and `LinkType` has names for it (AD-16).
  - py-pnet shall not choose a packet class for the link type. The documentation names it.
  - The link type is the lower 16 bits of its field in a `.pcap` file. The upper ones can state that each frame ends with a checksum. The reader keeps these bytes, and refuses a file with one of the 11 reserved bits, as the draft says. libpcap checks 10 of them.
  - The reader shall treat a stated size as a claim: it shall keep only bytes that arrived, and refuse more than 128 MiB, the largest size that libpcap allows for any link type.
  - It shall return a packet above the limit in the file header whole, and add a fraction of one second or more to the seconds. Programs write such files, and nothing is lost this way.
  - WHEN the file ends inside a packet, a block or its header, the reader shall first yield every whole packet and then raise `EOFError`. A size or block that can't be right shall raise `PacketError`. After either, the iteration is over.
  - An error of the file itself shall pass through. The next step shall then go on where the reader stopped. Only a `StopIteration` becomes a `RuntimeError`, as in Python's generators: `next` in a wrapper around a download can raise it, and a loop would take a cut-off file for a complete one.
  - After a wrong answer of the file, such as more bytes than the reader asked for, the iteration is over, because bytes are missing.
  - No class can inherit from `CapturedPacket`, like those from Rust. This can be allowed later without a breaking change.
  - Two threads can't use a reader at the same time. The second one shall get a `RuntimeError`, also from `close`. A channel wakes the thread that waits, but nothing can wake one that reads from a Python file.
- **Why a subclass of `bytes`:**
  - `Ethernet.parse(packet)`, slices and comparisons work as with the bytes from a channel, so the same loop reads a file and a channel.
  - A channel can later return the same class, with the time at which the system received the packet. Saving a capture then keeps these times without a change in the script. With a separate record, `receive` could never do this, because its result would stop being `bytes`. The versions page of 1.0.0 allows a result to become a subclass.
  - The price is about 100 ns for each packet: 188 against 87 ns in the spike of AD-18, and 532 against 424 ns with three layers parsed. PyO3 can't extend `bytes` in one build for all versions (AD-10). So the class is written in Python, and Rust creates the objects.
  - A slice or `bytes(packet)` is plain bytes without the numbers. That is what a developer expects from a part of a packet.
- **Not chosen:** a record with the bytes in a field `data`. It would compare the time too, but every script would need one more step for each packet, and files and channels would stay different forever.
- **Why an error for a cut-off file:** tcpdump reports it too, after the last whole packet. Without it, a script can't tell a complete capture from a damaged one. `EOFError` is separate from `PacketError`, because a program that was stopped while it wrote often leaves such a file, and its packets are still good.
- **Not chosen:** a `datetime` next to `time_ns`. It has only microseconds. It can be added later, and the documentation shows the conversion.

### AD-20 — Writing makes one kind of file

- **Binds:** E06
- **Prevents:** files that other programs refuse, and options that nobody needs but that stay for years.
- **Rule:**
  - `PcapWriter` shall write `.pcap` files of version 2.4 with times in nanoseconds, in little-endian order.
  - It shall write no packet that libpcap would refuse: at most 262,144 bytes, 1 MiB for USBPcap, 8 MiB for EBHSCR (279) and 128 MiB for D-Bus (231), with a time from 1970 to 2106. The limit for the link type also goes into the file header, because 0 is not allowed there and libpcap can cut what is above it.
  - It shall refuse an argument `original_length` below the size of the packet, but keep such a value of a `CapturedPacket`. The draft allows it exactly there.
  - A writer has one link type: its argument, otherwise that of the first `CapturedPacket`, and Ethernet for all other bytes. Channels for frames return Ethernet frames, except with the option `ethertype`. It shall refuse a `CapturedPacket` with another link type. Its property `link_type` is `None` until something decides it. A `write` that is refused decides nothing.
  - With a link type as argument, it shall write the file header at once, otherwise with the first packet, `flush` or `close`. So a capture without packets is a valid file. `flush` and `close` then decide for Ethernet. The constructor shall call `file.write(b"")`, so a file in text mode or one that is open only for reading is noticed at once.
  - Threads that write shall wait for each other in a queue. Without the queue, a thread that writes without a pause would keep out all others, also one that calls `close`: it has the GIL each time the writer is free. While a thread runs its signal handlers, others may pass it, and it keeps its place. A handler can then write, and wait for other threads that write. It shall run before its thread takes its turn. IF it runs in the middle of a packet, THEN nobody can pass, because another packet would land in this one. Python's own buffered files have the same limit. IF the same thread calls the writer again while it writes, THEN it shall get a `RuntimeError`, as from Python's own buffered files. Otherwise a signal handler that closes the writer would wait forever for its own thread.
  - IF an open file is not at its start, THEN the writer shall refuse it. A second header in the middle would make the file unreadable. A file without a position, such as a pipe, counts as being at its start.
  - IF a path ends in `.pcapng`, THEN the writer shall refuse it. So py-pnet can write this format later under the same name.
- **Why nanoseconds, and no choice:** nothing is lost, and libpcap, Wireshark and scapy read them. The files are as large as with microseconds.
- **Why not `.pcapng`:** its extra features are several link types, names and comments in one file. Channels give none of them, and tcpdump, Wireshark and scapy read `.pcap` just as well. The draft for `.pcap` now has the status "Historic", so this format won't change any more.
- **Why not adding to a file:** the writer would have to read the whole file first, to find out whether its last packet is complete. A new file for each run is safer, and `mergecap` joins them.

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
| Capture files | `PcapReader(file)` and `PcapWriter(file)` take a path or an open binary file; context manager; the reader is iterable once |
| Points in time | Nanoseconds since 1970 in UTC as `int`, in names that end in `_ns` |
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
src/captures/         reader and writer for capture files
src/pnet/          facade, constants, _core.pyi, py.typed
parity/               inventory and its extraction script
tests/packets/        no privileges
tests/channels/       marked "privileged"
tests/captures/       no privileges, a memory limit for large files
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
| Captured packet and link types | Planned | E06 | `src/captures/` |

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
| E06 Capture files | `src/captures/` | AD-1, AD-3, AD-5, AD-8 to AD-10, AD-15, AD-16, AD-18 to AD-20 |

## Explicitly deferred decisions

| Decision | Owner | Revisit when |
|---|---|---|
| Exact macro syntax and how it stores caller-set fields (AD-4) | E01 | First story |
| CI runner images and oldest supported Linux and macOS | E01 | CI is set up |
| Free-threaded wheels through `abi3t` | After v1 | A user asks |
| Writing `.pcapng`, and adding to an existing capture (AD-20) | After 1.1 | A user asks |

## Open questions

None.
