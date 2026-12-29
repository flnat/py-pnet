---
title: "Developers save packets to a .pcap file"
ticket: 2
status: done
interactive: false
review: "low"
baseline_revision: "d1b9414"
---

# Developers save packets to a .pcap file: result

## Verification & AC Proof

On the maintainer's computer, all Python and Rust tests passed without root. The checks of the pull request run them on Linux with Python 3.12 and 3.15, and there also the tests that need root.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E06-REQ-17, E06-REQ-18 | `src/captures/writer.rs`, `src/captures/pcap.rs` | `test_the_file_holds_exactly_what_was_passed` with random packets, `test_a_packet_gets_the_current_time` | Pass |
| E06-REQ-19, E06-REQ-20 | `PcapWriter::write` | `test_a_copy_of_a_capture_is_the_same`, also for sizes below the captured one, `test_the_first_packet_decides_the_link_type`, `test_another_link_type_is_refused` | Pass |
| E06-REQ-21 | The same, `largest_packet` | `test_impossible_values_change_nothing`, `test_the_largest_packet_fits`, `test_a_wrong_link_type_does_not_empty_the_file` | Pass |
| E06-REQ-22 | `src/captures/pcap.rs` | `test_scapy_reads_the_same`, `test_tcpdump_prints_the_packets`, `test_libpcap_reads_a_large_packet_whole` | Pass with tcpdump 4.99.1 on macOS |
| E06-REQ-22 | The same | 360 random packets with 6 link types and an empty file, read with `tshark` of Wireshark 5.0.1 | The same times and sizes |
| E06-REQ-23 | `check_position`, `check_name` | `test_nothing_is_added_to_a_capture`, `test_a_pcapng_name_is_refused`, `test_a_pipe` | Pass |
| E06-REQ-24 | `PcapWriter::flush` | `test_other_programs_see_a_packet_after_flush` | Pass |
| E06-REQ-34 | `PcapWriter::finish_header` | `test_a_capture_without_packets`, `test_the_header_states_the_limit_of_the_link_type`, `test_tcpdump_reads_an_empty_capture` | Pass |
| E06-REQ-11, E06-REQ-12 | `PcapWriter::close` | `test_a_path_is_overwritten_and_closed`, `test_an_open_file_stays_open`, `test_a_closed_writer_raises` | Pass |
| E06-REQ-13 | `PcapWriter::put` | `test_a_full_disk` with 24 combinations of the place, the buffer and who opened the file, `test_a_file_can_take_a_part_at_a_time`, `test_a_full_pipe_that_does_not_block`, `test_an_error_while_closing_is_passed_on`, `test_a_file_must_take_bytes`, `test_the_end_of_an_iterator_is_an_error` | Pass |
| E06-REQ-25, E06-REQ-37 | `src/captures/turn.rs` | `test_threads_write_whole_packets` with 8 threads, `test_a_thread_waits_for_its_turn`, `test_a_thread_that_never_pauses_lets_others_in`, `test_the_thread_that_waits_longest_is_next`, `test_a_signal_handler_can_write_and_wait_for_other_threads` in 8 forms, `test_a_file_that_calls_its_writer_gets_an_error`, `test_a_signal_handler_does_not_wait_for_its_own_thread`, `test_a_signal_ends_the_wait_for_a_turn` | Pass |
| E06-REQ-26 | `docs/captures.md`, section "Save what a channel receives" | `test_a_channel_is_saved_until_ctrl_c` as root | Runs only in the checks of the pull request |
| E06-REQ-27 | `examples/write_pcap.py` | The tests of the examples, and the script with `tcpdump -nn -r` on its file | The two packets, with their addresses and ports |
| INV-1 | `PcapWriter` in `src/captures/writer.rs` | `test_a_file_that_keeps_its_writer_is_freed`, `test_a_packet_must_be_bytes` | Pass |
| INV-6 | `docs/captures.md` | `test_the_types_of_all_code_are_right` | Pass |
| INV-7 | `src/captures/writer.rs` | All tests in `tests/captures`, as a normal user | Pass |

40 mistakes were planted into the code, one after another. The tests notice 39 of them. The last one showed a check in `close` that wasn't needed, and it is gone. Two others went unnoticed at first and led to `test_a_file_that_takes_nothing_is_an_error` and `test_a_path_is_closed_if_close_cannot_write_the_header`.

After the last change of the queue, 12 more were planted into `src/captures/turn.rs`. The tests notice 11 of them. With the last one, other threads wait up to 0.1 s longer if a handler starts just when the turn of its thread comes. No test measures that.

## Rulings

- Ruling: after a write that took only a part of the bytes, signal handlers run before the next one - a signal can be the reason for the part, and the next write can wait forever - without this, Ctrl-C did nothing while a pipe was full.
- Ruling: `None` from `write` means "nothing written" for Python's raw files, and "everything written" for all other objects - raw files document it this way, and simple objects often return nothing - an object that behaves like a raw file without being one can lose data.
- Ruling: a raw file that takes 0 bytes is an error - the writer would try forever otherwise - none known.
- Ruling: the constructor writes 0 bytes to a file - this shows a wrong mode at once, also without a link type - an object that counts its calls sees one more.
- Ruling: `closed` and `link_type` don't wait for a thread that writes - they only read one value - none known.
- Ruling: `True` and `False` from `write` mean "everything written", like every other answer that isn't a number of bytes - Python would take them for 1 and 0, and the packet would be written again and again - none known.
- Ruling: waiting threads are in a queue - a thread that writes without a pause kept all others out, also one that called `close` - with 8 threads at full speed, a packet takes about 2 µs instead of 0.2 µs. One thread alone is as fast as before.
- Ruling: a thread leaves the queue while it runs its signal handlers, and comes back with its old number - a handler that waits for a thread behind its own one would wait forever otherwise - packets of other threads can come before that of the handler.

## Findings

- tcpdump 4.99.1 doesn't print packets above 262,144 bytes, but it copies them whole.

## Not verified

- Threads that still write while the program ends, on Linux. On macOS, the reviewer tested it.

## Not covered

- A signal handler can run while its own thread is in the middle of a packet. If it then waits for another thread that writes, both wait forever. This also happens with a normal file, because Python's buffered files run handlers after each write to the system. In 320 runs in which the handler joined other threads that wrote without a pause, it happened in none of 160 with 1 other thread, and in 17 of 160 with 4. Python's own files have the same limit. `docs/captures.md` says how to avoid it.
- An object that closes the writer in `__del__` at the very end of the program, while daemon threads still write: the program hangs.
- `close` in the child process after `os.fork()`, if other threads were writing: it hangs.
- `flush`, `write` or `tell` as a property that raises `StopIteration` when it is read: the error reaches the caller unchanged.

## Review

Level: low, one inline pass by the author. After it, the independent reviewer of this project checked commit 20651de, also with files that were really full. It found that a thread could wait forever for its turn. The commits after it have the queue, the answers `True` and `False`, `StopIteration`, and sentences in the documentation about `"wb"` and `close`. In commit 87de382, it found that a signal handler could wait forever for a thread behind its own one.
