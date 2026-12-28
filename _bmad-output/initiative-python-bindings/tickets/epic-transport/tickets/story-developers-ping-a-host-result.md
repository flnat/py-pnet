---
title: "Developers ping a host over IPv4 and IPv6"
ticket: 1
status: done
interactive: false
review: "low"
baseline_revision: "2942bbe"
---

# Developers ping a host over IPv4 and IPv6: result

## Verification & AC Proof

Tests ran on 2026-12-28 in a debug build. As a normal user: on macOS arm64 with Python 3.12 on the maintainer's computer, and on GitHub's Linux and macOS machines. As root: only on GitHub's machines, with Python 3.12 and 3.15 on Linux and Python 3.12 on macOS. All 18 root tests passed on both systems.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| Root tests | `tests/channels/root.py`, `tests/channels/conftest.py` | `test_the_refusal_comes_before_the_first_test`, `test_refuses_a_computer_that_is_in_use` | Pass. `pytest -m privileged` also refuses on the maintainer's computer. |
| E03-REQ-01, E03-REQ-02, E03-REQ-03 | `src/channels/transport.rs`, `src/pnet/transport.py` | `test_pings_localhost_over_ipv4`, `test_pings_localhost_over_ipv6`, `test_delivers_what_was_sent` | Pass on Linux and macOS |
| E03-REQ-02 | `write` | `test_a_packet_that_is_too_large_keeps_the_channel_open` | Pass. The limit is 8192 bytes on macOS, for both IP versions. |
| E03-REQ-03 | `prepare` | `receives_a_packet_that_is_larger_than_the_default_queue_of_macos`, `a_queue_that_cannot_grow_is_an_error`, `test_delivers_what_was_sent` | Pass. The first one fails without the larger queue. |
| E03-REQ-04 | `open_channel` | `test_opening_without_the_right_is_a_permission_error` | Pass |
| E03-REQ-05 | `Destination` | `a_destination_needs_the_version_of_the_channel_and_no_zone`, `test_a_wrong_destination_is_a_value_error` | Pass |
| E03-REQ-06, INV-2, INV-3 | `read`, `write`, the wait loop | `test_a_timeout_leaves_the_channel_open`, `test_ctrl_c_ends_a_wait_without_a_timeout`, `test_closing_ends_the_loop_and_the_wait_of_other_threads`, `waits_for_the_whole_timeout_without_a_busy_loop` | Pass |
| E03-REQ-07, INV-1 | `without_ipv4_header`, which S3 turned into `ipv4_header_length` | `a_malformed_ipv4_header_leaves_the_channel_usable` | Pass |
| INV-4 | `receive` in `src/channels/transport.rs` | None | By design: `receive` returns Python `bytes`, which are a copy. |
| INV-6 | `src/pnet/_core.pyi` | `mypy --strict`, stub regenerated on Linux in CI | Pass |

## Rulings

- Ruling: the socket never blocks, and `poll` waits for it - pnet repeats an interrupted system call by itself, so a blocking socket would ignore Ctrl-C and `close` - none known.
- Ruling: on macOS the queue of the socket grows from 8192 to 262144 bytes - macOS drops a packet that doesn't fit without an error, and pnet leaves the default - a channel can hold up to 256 KiB of memory in the system.
- Ruling: child processes don't inherit the socket - this is what Python does with its own sockets, but not pnet - a program that wants to pass it on has to say so.
- Ruling: the address of an IPv6 sender comes without its zone, such as `%eth0` - `send` can't take a zone either, and `interfaces()` leaves it out too - a link-local sender can't be answered.
- Ruling: a malformed packet ends a `for` loop with `PacketError` - the error would be lost otherwise - the program can start a new loop on the same channel.
- Ruling: `packets::build` is now visible inside the crate - channels take the same arguments as packets - none known.
- Ruling: parity still lists the transport entries as pending - S3 binds or excludes all of them at once - none known.

## Findings

- The first macOS run with a packet of 8192 bytes, in S3, showed that the default queue loses it. The tests of this story stopped at 8020 bytes before.
- A test of the wait loop ended the test program on GitHub's macOS machine, twice in two runs. A late signal arrived after its handler was gone. Fixed on `wait-loop` in 2942bbe.
- GitHub runs no checks on a pull request that conflicts with its base branch, and does not say so in the list of checks.

## Not verified

- Traffic over a real network. All root tests use loopback.
- `send` reaching its timeout. Loopback always takes the packet at once.
- Channels from the released package, except the IPv4 ping, which ran with 0.2.0a4 from PyPI (see the epic). The wheel jobs run the tests of a normal user only.

## Review

Level: low, one inline pass by the author. Corrected: a huge `version` raised `OverflowError` instead of `ValueError`.
