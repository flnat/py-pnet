---
title: "Developers copy packets and name unknown numbers"
ticket: 2
status: done
interactive: false
review: "low"
baseline_revision: "3079279"
---

# Developers copy packets and name unknown numbers: result

## Verification & AC Proof

Tests ran on macOS arm64 with Python 3.12 on the maintainer's computer on 2026-12-29, in a release build: 1399 Python tests and 44 Rust tests passed. 3 Python tests only run elsewhere. CI runs them on Linux with Python 3.12 and 3.15.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E05-REQ-05 | `__copy__`, `__deepcopy__` and `__reduce__` in `src/packets/declare.rs` | `test_a_copy_is_like_the_original` | Pass for all 36 types and every pickle protocol, with built, parsed, damaged, cut-off and changed packets |
| E05-REQ-05 | The same in `src/support/address.rs`, `src/channels/interface.rs` and `src/channels/datalink/options.rs` | `test_addresses_can_be_copied`, `test_an_interface_can_be_copied`, `test_every_possible_interface_can_be_copied`, `test_a_fanout_can_be_copied` | Pass |
| E05-REQ-05 | The same | `test_works_in_a_dataclass`, `test_packets_go_to_another_process_and_back` | Pass, with a new process that shares no memory |
| E05-REQ-06 | `Recipe::save` and `load` in `src/packets/build.rs` | `test_a_copy_is_like_the_original`, `test_messages_with_compressed_names_are_like_the_original` | Pass: the same packet or the same error after the same change |
| E05-REQ-07 | `load`, `has_possible_size` and `has_possible_parts` | `test_refuses_what_cannot_be_made`, `test_a_recipe_of_the_wrong_form_is_damaged`, `test_a_damaged_interface_is_refused` | Pass for 45 damaged packets, 17 recipes of the wrong form and 14 damaged interfaces. No error names a type from Rust. |
| E05-REQ-07 | `accepts_extension` | `test_loads_exactly_the_sizes_that_can_be_made` | Pass: for the 6 types that accept a wrong header length, loading accepts a size only if the public API can produce it |
| E05-REQ-07, INV-1 | `_load` in `src/packets/declare.rs` | `test_a_random_change_is_refused_or_harmless` | Pass for all 36 types |
| E05-REQ-07 | `Recipe::save` | `test_a_pickle_names_only_this_package` | Pass for protocols 4 and 5: pickles refer only to names from pnet, so a program can limit what its pickles may use. Older protocols need names from Python too, such as `copyreg.__newobj_ex__` for `Fanout`. |
| E05-REQ-08, E05-REQ-09 | `Number` in `src/pnet/_constants.py` | `test_every_number_of_the_field_is_a_member`, `test_other_values_are_an_error` | Pass for every number of all 24 types. The widths come from the ranges that the fields accept. |
| E05-REQ-10 | `NumberType` | `test_every_number_of_the_field_is_a_member` | Pass on Python 3.12, 3.13, 3.14 and 3.15. Without the metaclass, it fails on 3.12. |
| INV-6 | `src/pnet/_core.pyi`, `src/pnet/_constants.py` | `mypy --strict`, stub regenerated; pyright by hand | Pass. Both see `ICMPv6Type(143)` as an `ICMPv6Type`. |

38 mistakes were planted in the code, one at a time. The tests noticed 35 of them at once and the other 3, all in the check of DNS sections, after 3 more cases were added. Apart from the test suite, 90,000 random packets with up to 6 changes were pickled after each change. All of them loaded, and `replace` gave the same result on both sides.

By hand: a parsed packet went through a `multiprocessing` pool and came back equal, and `ICMPv6Type(143).name` is `UNKNOWN_143`. Pickling a small packet takes about 1 µs in each direction.

## Rulings

- Ruling: `copy.copy` and `copy.deepcopy` return the same object - nothing in a packet can change, and Python does the same for text and tuples - none.
- Ruling: a pickle holds how the packet was built, not only its bytes - otherwise `replace` on the copy would keep the old checksum - another version of py-pnet may not be able to read the pickle. The guide says so.
- Ruling: `FanoutType` accepts numbers without a name like all others, but `Fanout` still refuses them - pnet has no option for them - none.
- Ruling: the flags stay as they are - `IntFlag` already accepts every number, because flags are combined.
- Ruling: two lookups of the same unknown number give two objects - a table of them would grow with what arrives from the network - `is` doesn't work, and the docs say to use `==`.
- Ruling: the name of an unknown number has its decimal value, also for `EtherType` - the same rule for all types.

## Findings

- On macOS, pnet panics if the name of an interface has more than 16 bytes. The system allows no such name, but a damaged pickle could have one. Loading refuses it.
- Built DNS messages can hold records with a wrong length. Loading can't check how many records such a section has, only that the number is possible. So a damaged pickle can load with a wrong computed count, and `replace` keeps it until the section or its count is replaced. This is harmless, because a caller can pass a wrong count too. A cut-off TCP header with a computed checksum but no addresses also loads. It behaves like a parsed one.

## Not verified

- Python 3.15 on macOS. CI runs it after the merge.

## Review

Level: low, one inline pass by the author. An independent reviewer then read the pull request and tried 3.2 million damaged pickles, about 4.5 million recipes and 1.9 million random packets. There was no crash and no copy that differs. The reviewer planted faults of their own, and the tests missed two. Both are covered now.
