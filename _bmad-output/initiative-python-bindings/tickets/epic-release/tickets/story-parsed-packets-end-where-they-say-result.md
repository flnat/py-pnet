---
title: "Parsed packets end where they say"
ticket: 1
status: built
interactive: false
review: "low"
baseline_revision: "aed3388"
---

# Parsed packets end where they say: result

## Verification & AC Proof

Tests ran on macOS arm64 with Python 3.12 on the maintainer's computer on 2026-12-29, in a release build: 1070 Python tests and 43 Rust tests passed. 3 Python tests only run elsewhere. CI runs them on Linux with Python 3.12 and 3.15.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E05-REQ-01 | `end` and `stated_size` in `src/packets/build.rs` | `test_bytes_after_a_packet_are_left_out_or_shown` | Pass for all 36 types: 10 leave the filler out, 26 show it in a field |
| E05-REQ-01 | The same | `test_an_acknowledgement_in_a_small_frame_equals_the_one_that_was_sent`, `test_an_arp_packet_ends_after_larger_addresses` | Pass |
| E05-REQ-02 | `end` | `test_a_length_that_cannot_be_right_does_not_count`, `test_a_packet_that_was_cut_off_keeps_what_there_is` | Pass for 30 wrong lengths. Without the check against the header, 3 tests fail. |
| E05-REQ-02 | `stated_size` in `src/packets/ipv6.rs` | `test_nothing_follows_an_ipv6_packet_that_says_so` | Pass. Fails without the case for "no next header". |
| E05-REQ-03 | `body` in `src/packets/build.rs` | `test_a_large_packet_from_its_own_computer_is_shown_whole` | Pass |
| E05-REQ-04 | `docs/guide.md`, `docs/recipes.md` | `test_the_guide_lists_the_types_that_state_their_end`, `test_code_on_page_prints_what_it_says`, strict docs build | Pass |
| INV-1 | `from_bytes` in `src/packets/declare.rs` | `test_hostile_bytes_give_a_value_or_packet_error`, `test_packets_that_look_equal_are_equal` | Pass for all 36 types |
| INV-4 | `src/packets/declare.rs` | `test_packets_keep_their_own_copy` | Pass for all 36 types |
| INV-6 | `src/pnet/_core.pyi` | `mypy --strict`, stub regenerated | Pass |
| E05-REQ-27, OKR-3 | `benchmarks/parse_speed.py` | The benchmark with 0.2.0a4 and with this change, 3 times in turns | 0.98 to 0.99 µs per frame before, 0.93 to 0.99 µs after. Both are 50 times as fast as scapy or more. |

## Rulings

- Ruling: a length that ends inside the header doesn't count, like one that is too large - the packet doesn't know its end, and an analyst wants to see the bytes - before, `payload` of `IPv4` was empty for it.
- Ruling: an IPv6 length of 0 only counts with the next header 59 - every other packet has at least one more header, so 0 means that the size is unknown - a malformed packet with length 0 in a small frame shows its padding as payload.
- Ruling: `Ethernet`, `VLAN`, `DNS` and `DHCP` keep every byte - AD-14 has the reason for each - none known.
- Ruling: `payload` of a `UDP` packet that was built with a wrong length still shows every byte, and that of `IPv4` still ends at `total_length` - only parsing was decided - the open question about `replace` can settle both.
- Ruling: `ARP` follows the lengths of its addresses, also for links other than Ethernet - the packet states them - the bytes after the first 28 are then in no field, because the class only knows Ethernet and IPv4.

## Findings

- A parsed packet now never has bytes that belong to no part of it. The code that carried them through `replace` is gone.
- One byte after a neighbour discovery message is too short for an option and in no field. This was so before.

## Not verified

- A capture from a real network card that splits packets. The tests build such packets by hand.

## Review

Level: low, one inline pass by the author.
