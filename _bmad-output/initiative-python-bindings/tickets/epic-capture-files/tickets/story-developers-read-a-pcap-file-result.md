---
title: "Developers read a .pcap file"
ticket: 1
status: done
interactive: false
review: "low"
baseline_revision: "e0d788f"
---

# Developers read a .pcap file: result

## Verification & AC Proof

On the maintainer's computer, all Python and Rust tests passed without root. The checks of the pull request run them on Linux with Python 3.12 and 3.15.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E06-REQ-01, E06-REQ-02, E06-REQ-04 | `src/captures/pcap.rs`, `src/captures/packet.rs` | `test_every_variant_gives_what_the_file_has`, `test_scapy_reads_the_same` with random packets in both byte orders and both units | Pass |
| E06-REQ-01 | The same | `test_a_packet_can_be_above_the_limit_of_the_file`, `test_a_fraction_can_have_more_than_a_second` | Pass |
| E06-REQ-02, INV-1 | `src/pnet/_captures.py` | `test_nothing_can_be_set`, `test_it_works_like_bytes`, `test_numbers_must_fit_into_a_file`, `test_a_packet_needs_bytes`, `test_nothing_can_inherit_from_it` | Pass |
| E06-REQ-03 | `Header::next` | `test_the_largest_time_is_exact` | 4294967295999999999 |
| E06-REQ-05 | `src/pnet/_captures.py` | `test_copies_keep_everything` with every pickle protocol, also for a packet whose original size is below its own | Pass |
| E06-REQ-06 | `Source::fill` in `src/captures/source.rs` | `test_memory_stays_small[2 GiB]` in a process of its own | The process grew by 0.6 MiB on macOS. The limit in the test is 16 MiB. |
| E06-REQ-07 | The same | `test_memory_stays_small[claims]`, `the_buffer_grows_only_with_the_bytes_that_arrive`, `test_an_impossible_size_ends_the_file` | Pass |
| E06-REQ-08 | `Header::read`, `Header::next` | `test_a_file_that_is_cut_off_gives_its_whole_packets` for each of the 332 places, `test_nothing_follows_the_end` | Pass |
| E06-REQ-09, E06-REQ-36 | `Header::read` | `test_other_files_are_refused`, `test_a_reserved_bit_of_the_link_type_is_an_error`, `test_the_link_type_is_only_the_lower_half_of_its_field` | Pass |
| E06-REQ-10 | `Source::read` | `test_a_packet_from_a_pipe_does_not_wait_for_the_next`, buffered and raw | Pass |
| E06-REQ-11, E06-REQ-12 | `src/captures/reader.rs` | `test_a_path_is_opened_and_closed`, `test_a_path_to_another_file_is_closed_again`, `test_an_open_file_stays_open`, `test_a_closed_reader_raises` | Pass |
| E06-REQ-13 | `Source::read` | `test_a_file_without_data_is_not_at_its_end` with a non-blocking pipe, `test_an_error_of_the_file_passes_and_reading_goes_on`, `test_text_files_are_refused`, `test_a_path_that_does_not_exist`, `test_the_end_of_an_iterator_is_not_the_end_of_the_file`, `test_a_wrong_answer_ends_the_file` | Pass |
| E06-REQ-14, E06-REQ-16 | `docs/captures.md`, `examples/read_pcap.py` | `test_code_on_page_prints_what_it_says`, `test_the_docs_name_every_link_type`, `test_the_docs_find_the_ip_packet_of_a_tunnel`, `test_read_pcap_knows_several_link_types` | Pass |
| E06-REQ-16 | `examples/read_pcap.py` | The script and `tcpdump -nn -tt -r` on files that scapy wrote: Ethernet, SLL, SLL2, raw IP, nanoseconds, big-endian | The same addresses, ports, sizes and times |
| E06-REQ-01 | `PcapReader` | Four `.pcap` files from `editcap` of Wireshark 5.0.1, compared with `tshark` | The same times and sizes |
| E06-REQ-10 | `PcapReader(sys.stdin.buffer)` | `tcpdump -r file -U -w -` into a script | The same packets |
| E06-REQ-15 | `benchmarks/parse_speed.py` | Six runs on macOS arm64 with packets of 570 bytes in a file | 2.3 to 2.6 times as fast as scapy's `RawPcapReader` |
| INV-1 | `PcapReader` in `src/captures/reader.rs` | `test_a_second_thread_gets_an_error_and_no_packet_is_lost`, `test_threads_share_the_packets`, `test_damaged_files_end_in_a_documented_error`, `test_a_file_that_keeps_its_reader_is_freed` | Pass |
| INV-6 | `docs/captures.md` | `test_the_types_of_all_code_are_right` | Pass |

27 mistakes were planted into the code, one after another. The tests notice all of them. Four went unnoticed at first: one didn't fit the code, two led to `test_nothing_follows_the_end` for a file that grows and to the Rust test of the buffer, and one showed a method that wasn't needed.

## Rulings

- Ruling: the reader refuses a file object that returns more bytes than it was asked for - otherwise it could not limit its memory - an object that ignores the size doesn't work. The reader is at its end then, because the bytes of this answer are missing.
- Ruling: in text mode, the error is a `TypeError` that names the mode `"rb"`, also if Python's file raises a `UnicodeDecodeError` first - the file is right and only the mode is wrong - the original error is its cause.
- Ruling: `closed` is `False` while another thread reads - a reader in use is open - none known.
- Ruling: the numbers of a packet are in one hidden attribute, set by Rust - reading a whole packet takes 190 ns this way, and the constructor alone would take 390 ns - `CapturedPacket` is final, and the attribute is internal.

## Findings

- On a non-blocking file, `read1` returns `b""` also if there is only no data yet. The reader asks again with `read(1)`, as AD-18 says.
- scapy's `RawPcapReader` takes about 0.35 µs for a packet from memory and 0.45 to 0.51 µs from a file. The benchmark uses a file, because that is what people read.

## Not verified

- A file that tcpdump captured from a network, because this needs root. tcpdump copied files that scapy had written instead.
- The column "Comes from" in the table of link types. It follows the documentation of libpcap and tcpdump.

## Review

Level: low, one inline pass by the author. After it, the independent reviewer of this project checked commit d1b9414 and found nothing that blocks. The second commit has the changes that came out of it: `StopIteration` from the file, wrong answers, no subclasses of `CapturedPacket`, and three sentences in the documentation.
