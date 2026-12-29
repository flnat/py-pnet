---
title: "Developers read a .pcapng file"
ticket: 3
status: done
interactive: false
review: "low"
baseline_revision: "20651de"
---

# Developers read a .pcapng file: result

## Verification & AC Proof

On the maintainer's computer, all Python and Rust tests passed without root. The checks of the pull request run them on Linux with Python 3.12 and 3.15.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E06-REQ-28, E06-REQ-31 | `src/captures/pcapng.rs` | `test_every_section_gives_what_it_has` with random sections, interfaces and blocks in both byte orders, `test_a_section_has_only_its_own_interfaces` | Pass |
| E06-REQ-28 | The same | `test_a_file_of_wireshark` on a file that `editcap` 5.0.1 wrote, compared with scapy | Pass |
| E06-REQ-28 | The same | 9 files from `editcap` and `mergecap` 5.0.1, one of them with 7 interfaces, compared with `tshark` | The same times and sizes |
| E06-REQ-29, E06-REQ-30, E06-REQ-31 | The same | 48 random files with offsets, limits, both byte orders and several sections, compared with `tshark` | 266 packets, no difference |
| E06-REQ-29 | `Interface::time_ns` | `test_every_resolution_is_exact` for all 256 values, `test_every_offset_is_exact`, `test_a_time_can_be_far_away` | Pass |
| E06-REQ-30 | `Blocks::read_packet` | `test_a_simple_packet_has_no_time` | Pass |
| E06-REQ-32 | `Source::discard` in `src/captures/source.rs` | `test_every_section_gives_what_it_has`, `test_ctrl_c_works_while_the_reader_skips_blocks` | Pass |
| E06-REQ-06, E06-REQ-07 | The same, `check_size` in `src/captures/format.rs` | `test_memory_stays_small[blocks of 1 GiB]` in a process of its own | The process grew by 0.2 MiB on macOS. The limit in the test is 16 MiB. |
| E06-REQ-33, INV-4 | `check_length`, `read_option`, `Blocks::read_packet` | `test_a_broken_block_ends_the_file` with 26 kinds of damage, `test_a_wrong_byte_order_at_the_start` | Pass |
| E06-REQ-35 | `Blocks::start_section` | `test_a_section_of_another_version_is_skipped`, `test_a_skipped_section_can_be_cut_off` | Pass |
| E06-REQ-08 | `Blocks::next` | `test_a_file_that_is_cut_off_gives_its_whole_packets` for each place in a file | Pass |
| E06-REQ-10 | The same | `test_a_packet_from_a_pipe_does_not_wait_for_the_next`, `test_an_error_at_any_place_does_not_stop_the_reader` | Pass |
| INV-1 | The same | `test_damaged_files_end_in_a_documented_error` | Pass |
| INV-6 | `docs/captures.md` | `test_the_types_of_all_code_are_right` | Pass |
| INV-7 | `src/captures/pcapng.rs` | All tests in `tests/captures`, as a normal user | Pass |
| Verify | `examples/read_pcap.py` | `test_read_pcap_reads_a_file_of_wireshark`, and the same captures as `.pcap` and `.pcapng` | The same lines for both formats. tcpdump shows the same packets and times. |

39 mistakes were planted into the code, one after another. The tests notice all of them.

A packet of 570 bytes takes 183 ns, against 172 ns in a `.pcap` file and 940 ns with scapy's `RawPcapNgReader` (Python 3.12, macOS arm64).

## Rulings

- Ruling: the reader yields a packet as soon as its bytes are there, before the rest of its block - E06-REQ-10 asks for it, and options can be as large as 4 GiB - if the end of the block is damaged or missing, the error comes after this packet.
- Ruling: the reader goes from block to block through a section of another version, and doesn't use the length that the section states - it can be missing or wrong - a version that changes the structure of the blocks ends in a `PacketError`.
- Ruling: if an interface states its resolution or offset twice, the file is damaged, also if both are the same - the draft forbids it, nobody can know which one is right, and tcpdump refuses such a file too - it can be allowed later without a breaking change.
- Ruling: the reader looks for signals each time it reads from the file - a file can have any number of blocks without a packet, and Ctrl-C would do nothing until the end - none known.
- Ruling: `.pcap` and `.pcapng` share one class, and errors name the packet and not the block - people know packet numbers from other programs, and nobody counts blocks - none known.

## Findings

- tcpdump 4.99.1 on macOS stops with an error at a file whose interfaces have different link types. Wireshark reads it.
- `mergecap` writes the paths of its input files and the version of the operating system into its output. The test file comes from `editcap`, which adds only its own name.
- scapy ignores the offset of an interface, looks for the interfaces of later sections in the first one, reads nothing of a simple packet if the limit is 0, and cuts packets above 65,535 bytes. The test against scapy uses none of these.
- An interface takes 16 bytes of memory and at least 20 in the file. So a section with 10 million interfaces needs about 155 MiB (measured by the reviewer), and a compressed one can be small. E06-REQ-06 allows this.

## Not verified

- A file that Wireshark or `dumpcap` captured from a network, because this needs root.
- A file with a section of version 1.2 that a program wrote. The tests build such sections themselves.

## Review

Level: low, one inline pass by the author. After it, the independent reviewer of this project checked commit 5d9b70d and found nothing that blocks. The commit after the merge has the changes that came out of it: an error for a unit or offset that is stated twice, the smallest size of a section, a clearer text for an unknown interface, and a test that needs no large file.
