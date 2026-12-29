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

Tests ran on macOS arm64 with Python 3.12 on the maintainer's computer on 2026-12-29, in a release build: 1490 Python tests and 44 Rust tests passed. 3 Python tests only run elsewhere. CI runs them on Linux with Python 3.12 and 3.15. The tests of lengths, changes and copies also passed with the built wheel on Python 3.13, 3.14 and 3.15.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E05-REQ-28 | `Build::excesses` and `Draft::limit` in `src/packets/build.rs` | `test_content_beyond_a_stated_length_is_an_error` | Pass for all 19 lengths, in a parsed packet, in one with a length that was passed, and in pickled copies of both |
| E05-REQ-28 | The same | `test_options_can_push_the_payload_beyond_the_length`, `test_a_repaired_header_makes_the_length_count` | Pass |
| E05-REQ-29 | `Draft::check_lengths` | `test_the_error_names_the_counts_of_all_sections`, `test_the_error_names_the_options_if_they_are_too_large_alone` | Pass: the error names every length that has to change |
| E05-REQ-28, E05-REQ-29 | The same | `test_new_content_can_be_read_again` | Pass for all 36 types: `parse` reads all of the new content again, or `replace` raises the error, `parse` would have lost a part, and the same call with the fields from the message works |
| E05-REQ-28, E05-REQ-30 | The same | `test_a_changed_packet_equals_a_new_one` | Pass for all 36 types: an error exactly when the model in the test expects one |
| E05-REQ-29 | `Excess::problem` | `test_content_beyond_a_stated_length_is_an_error`, `test_a_checksum_with_known_addresses_can_be_computed_again` | Pass, with the exact text for each length |
| E05-REQ-30 | `Draft::keeps`, `Build::stated_size` | `test_a_length_that_says_unknown_is_no_limit`, `test_a_packet_that_was_cut_off_has_room_up_to_its_length`, `test_a_length_that_is_already_wrong_allows_other_changes`, `test_a_payload_that_takes_no_room_is_no_error`, `test_types_without_a_length_take_any_payload` | Pass |
| E05-REQ-31 | `draft` in `src/packets/declare.rs` | `test_building_keeps_bytes_after_a_wrong_length`, `test_a_changed_packet_equals_a_new_one` | Pass |
| INV-1 | The same | `test_a_damaged_packet_keeps_or_refuses_a_change` | Pass for all 36 types: random changes to damaged packets give a packet or a `PacketError` |
| INV-6 | `docs/guide.md`, `docs/recipes.md` | `test_the_types_of_all_code_are_right` | Pass |

32 mistakes were planted in the code, one at a time. The tests noticed 30 of them at once and the other 2 after 2 cases were added. The independent reviewer found one more that the tests missed. It is covered now.

`replace` is as fast as before. For five kinds of calls, the fastest of 140,000 runs took between 132 and 385 ns with this change, and between 143 and 373 ns without it.

## Rulings

- Ruling: the error also covers the variable part of `IPv6Extension`, `IPv6Routing` and `USBPcap`, the records of `DNS` and the address of `SLL` and `SLL2` - their end is lost in the same way - more calls raise an error than the words "payload or options" say.
- Ruling: `Ethernet` and `VLAN` never raise it - pnet treats their length as a protocol, and nothing computes it - none.
- Ruling: new options that push an unchanged payload beyond `total_length` raise it too - the end of the payload is lost in the same way - none.
- Ruling: a length that would end inside the header only because the header grows is a limit - `parse` would ignore it, but other readers would not - none.
- Ruling: for `TCP` and `UDP`, the message says to call `with_checksum`, also if the old checksum was 0 - it is the only way to get a checksum - it is not needed for a `UDP` packet that is meant to have none.

## Findings

- Story 2 had a mistake: a header that was cut off and then got new options could be pickled, but not loaded, if the new options had the largest possible size or a size that no header length can state. `has_possible_size` now accepts every size that building accepts. `test_loads_exactly_the_sizes_that_can_be_made` tries both ways to make such a packet.

## Not verified

- What happens to content that is shorter than stated. The maintainer has not decided it yet, so it works as before: with fewer options than the header states, the payload is read as options.

## Review

Level: low, one inline pass by the author. An independent reviewer then made 7.4 million random calls for all 36 types. No new content went beyond a length without an error. In 2.16 million calls that were compared with the version before, only the new error differed.
