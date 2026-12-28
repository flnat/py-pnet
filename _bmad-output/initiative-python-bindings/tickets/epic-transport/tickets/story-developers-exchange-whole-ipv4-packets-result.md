---
title: "Developers exchange whole IPv4 packets"
ticket: 3
status: built
interactive: false
review: "low"
baseline_revision: "06c3e91"
---

# Developers exchange whole IPv4 packets: result

## Verification & AC Proof

Tests ran on 2026-12-28 in a debug build, in pull request #27. As a normal user: on macOS arm64 with Python 3.12 on the maintainer's computer, and on GitHub's Linux and macOS machines. As root: only on GitHub's machines, with Python 3.12 and 3.15 on Linux and Python 3.12 on macOS. On commit 6708f3d, all root tests passed on both systems, apart from those that only run on one of them.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E03-REQ-11, E03-REQ-12 | `read`, `restore_ipv4_header` in `src/channels/transport.rs` | `test_a_whole_packet_arrives_as_it_was_sent`, `test_a_whole_packet_keeps_its_options` | Pass on Linux and macOS, for 20 to 8192 bytes |
| E03-REQ-12 | `restore_ipv4_header` | `restores_the_header_of_a_whole_packet_on_macos` | Pass, for 20 to 65535 bytes |
| E03-REQ-12 | None: a plain socket | `test_macos_still_changes_the_header` | Pass on macOS, so the correction is needed |
| E03-REQ-11, wrong total length | `send` | `test_linux_corrects_a_total_length_that_macos_refuses` | Pass. macOS answers `EINVAL`. |
| E03-REQ-11, checksum and identification | `send` | `test_the_system_replaces_the_checksum_and_an_identification_of_0` | Pass on Linux and macOS |
| E03-REQ-11, route | `send` | `test_linux_takes_the_route_to_the_destination_and_macos_to_the_header` | Pass on Linux and macOS |
| E03-REQ-03, largest packets | `prepare` | `test_large_packets_arrive` | Pass on Linux and macOS, for up to 65515 bytes over IPv4 and IPv6 |
| INV-1 | `send`, `ipv4_header_length` | `test_a_whole_packet_without_a_whole_header_is_refused`, `returns_whole_packets_with_their_header` | Pass |
| E03-REQ-13 | `open_channel` | `test_ipv6_has_no_whole_packets`, `test_whole_packets_have_their_own_ttl_and_ecn` | Pass |
| E03-REQ-14, OKR-1 | `parity/status.toml` | `python -m parity.check` | "Channels: datalink pending, transport bound", no gaps |
| Channel plan | `fileno` | `test_works_with_select`, `test_a_selector_can_forget_a_closed_channel` | Pass on Linux and macOS |
| INV-6 | `src/pnet/_core.pyi` | `mypy --strict`, stub generated again on Linux in CI | Pass |

## Rulings

- Ruling: `ttl` and `ecn` are errors on a channel with whole packets - the system takes both from the packet and ignores the options without an error - none known.
- Ruling: a wrong total length goes to the system as it is - the caller's values win, as in the packet builder - Linux corrects it and macOS refuses it, so a program behaves differently on both.
- Ruling: pnet's packet iterators are left out of the parity - a channel is its own iterator and returns bytes (AD-7) - none known.

## Findings

- The first macOS run of this story lost packets of 8192 bytes. The fix went into #24, see the result of S1.
- The inventory of #22 added pnet's iterators. The rebase had to account for them.
- The parity test of #22 failed in #26 alone, but not in #27. Only checking each branch on its own showed it.

- An error from `fileno` of a closed channel kept `selectors` from forgetting it. The channel after it then got the same number, and couldn't be registered. A closed channel now returns -1.
- Limits of several seconds in the timed tests hid a wait that ends late. The tests now measure up to three times, and one run must be on time.

## Not verified

- Traffic over a real network. All root tests use loopback.

## Review

Level: low, one inline pass by the author. An independent reviewer then read the pull request. Their findings are corrected: the number of a closed channel, the timed tests, missing checks of the four ECN values, and missing docs about the route, the checksum and pnet's `buffer_size`.
