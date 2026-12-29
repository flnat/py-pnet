---
title: "Edited packets keep all of their new content"
ticket: 7
status: built
interactive: false
review: "low"
baseline_revision: "c755cfb"
---

# Edited packets keep all of their new content: result

## Verification & AC Proof

Tests ran on macOS arm64 with Python 3.12 on the maintainer's computer on 2026-12-29, in a release build: 1501 Python tests and 44 Rust tests passed. 3 Python tests only run elsewhere. CI runs them on Linux with Python 3.12 and 3.15. The Python tests also passed with the built wheel on Python 3.13, 3.14 and 3.15. One of them was skipped there, because it needs mypy.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E05-REQ-28 | `Build::misfits` and `Draft::limit` in `src/packets/build.rs` | `test_content_that_does_not_fit_a_stated_length_is_an_error` | Pass for all 19 lengths, with content that is too large and, except for payloads, too small, in a parsed packet, in one with a length that was passed, and in pickled copies of both |
| E05-REQ-28 | The same | `test_options_can_push_the_payload_beyond_the_length`, `test_a_repaired_header_makes_the_length_count` | Pass |
| E05-REQ-29 | `Draft::check_lengths` | `test_the_error_names_the_counts_of_all_sections`, `test_the_error_names_the_options_if_they_are_too_large_alone`, `test_the_error_names_total_length_only_if_it_gets_wrong` | Pass: the error names every length that has to change, and no other |
| E05-REQ-28, E05-REQ-29 | The same | `test_new_content_can_be_read_again` | Pass for all 36 types: `replace` raises the error exactly if computing the length gives another number, except for shorter payloads. Without the error, or with the fields from the message, `parse` reads the new content and everything else again. |
| E05-REQ-28 | `Draft::fill` | `test_new_content_is_filled_up_like_in_a_new_packet` | Pass |
| E05-REQ-28 | `address_room` in `src/packets/sll.rs` | `test_an_address_needs_no_more_than_the_header_has_room_for` | Pass |
| E05-REQ-28, E05-REQ-30 | The same | `test_a_changed_packet_equals_a_new_one` | Pass for all 36 types: an error exactly when the model in the test expects one |
| E05-REQ-29 | `Room::problem` | `test_content_that_does_not_fit_a_stated_length_is_an_error`, `test_a_checksum_with_known_addresses_can_be_computed_again` | Pass, with the exact text for each length |
| E05-REQ-30 | `Draft::put_options`, `Draft::put_payload` | `test_a_shorter_payload_is_no_error`, `test_content_that_was_cut_off_can_stay` | Pass |
| E05-REQ-30 | `Draft::keeps`, `Build::stated_size` | `test_a_length_that_says_unknown_is_no_limit`, `test_a_packet_that_was_cut_off_has_room_up_to_its_length`, `test_a_length_that_is_already_wrong_allows_other_changes`, `test_a_payload_that_takes_no_room_is_no_error`, `test_types_without_a_length_take_any_payload` | Pass |
| E05-REQ-31 | `draft` in `src/packets/declare.rs` | `test_building_keeps_bytes_after_a_wrong_length`, `test_a_changed_packet_equals_a_new_one` | Pass |
| INV-1 | The same | `test_a_damaged_packet_keeps_or_refuses_a_change` | Pass for all 36 types: random changes to damaged packets give a packet or a `PacketError` |
| INV-6 | `docs/guide.md`, `docs/recipes.md` | `test_the_types_of_all_code_are_right` | Pass |

32 mistakes were planted in the code, one at a time. The tests noticed 30 of them at once and the other 2 after 2 cases were added. The independent reviewer found one more that the tests missed. It is covered now. For content that is shorter than stated, 36 more were planted. The tests noticed 28 at once and the other 8 after 2 tests and 2 cases were added. The reviewer found one more that they missed, a header that is new in front of a payload that is too long on purpose. It is covered now, and so are 6 mistakes in the corrections from this review.

The first version was as fast as the code before it: for five kinds of calls, the fastest of 140,000 runs took between 132 and 385 ns with it, and between 143 and 373 ns without it. That was measured before the corrections from the review.

The rule for shorter content costs up to 7 % more instructions per call for a parsed packet, such as about 4,100 instead of 3,900 for a new `ttl`, and about 1 % with a payload of 60,000 bytes. Packets that were built need about 2 % more, and `DNS` records as many as before. Instructions were counted because other programs were running, which made times unreliable.

## Rulings

- Ruling: the error also covers the variable part of `IPv6Extension`, `IPv6Routing` and `USBPcap`, the records of `DNS` and the address of `SLL` and `SLL2` - their end is lost in the same way - more calls raise an error than the words "payload or options" say.
- Ruling: `Ethernet` and `VLAN` never raise it - pnet treats their length as a protocol, and nothing computes it - none.
- Ruling: new options that push an unchanged payload beyond `total_length` raise it too - the end of the payload is lost in the same way - none.
- Ruling: a length that would end inside the header only because the header grows is a limit - `parse` would ignore it, but other readers would not - none.
- Ruling: fewer options with `header_length=None`, but without `total_length=None`, raise no error - the payload stays whole, and the packet looks cut off as with a shorter payload - `total_length` is too large then.
- Ruling: for `TCP` and `UDP`, the message says to call `with_checksum`, also if the old checksum was 0 - it is the only way to get a checksum - it is not needed for a `UDP` packet that is meant to have none.

## Findings

- Story 2 had a mistake: a header that was cut off and then got new options could be pickled, but not loaded, if the new options had the largest possible size or a size that no header length can state. `has_possible_size` now accepts every size that building accepts. `test_loads_exactly_the_sizes_that_can_be_made` tries both ways to make such a packet.
- The first version covered only content that goes beyond the length. It left out that shorter content is just as harmful where something follows: a parsed `TCPOption` with less data swallowed the option after it.
- In 0.2.0a4, fewer bytes for a parsed `NDPOption` or `IPv6Extension` were not filled up to the size that the header states. The message with the option could then no longer be read if another one followed, and the header took the start of the payload. `Draft::fill` adds the zeros now. The options of `IPv4` and `TCP` were filled up before.
- Since the first version, a damaged pickle of a `DNS` message that was marked as cut off could be loaded, although no message has this mark. `has_possible_parts` refuses it now.

## Not verified

- Python 3.13 and 3.14 in CI.

## Review

Level: low, one inline pass by the author. An independent reviewer then made 7.4 million random calls for all 36 types with the first version. No new content went beyond a length without an error. In 2.16 million calls that were compared with the version before, only the new error differed. The author made 70,000 random calls with the rule for shorter content, and all of them followed it. The reviewer then compared 4.1 million calls with a model of their own. They differed in two cases, which are corrected: zeros at the end of a new `SLL` address could be lost, and the error did not name `total_length` if it ended inside the old header but not inside the new one.
