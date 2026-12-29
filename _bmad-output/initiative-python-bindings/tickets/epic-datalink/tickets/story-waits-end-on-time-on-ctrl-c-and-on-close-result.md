---
title: "Waits end on time, on Ctrl-C and on close"
ticket: 1
status: done
interactive: false
review: "low"
baseline_revision: "d2acd5c"
---

# Waits end on time, on Ctrl-C and on close: result

## Verification & AC Proof

Tests ran on macOS arm64 with Python 3.12 and 3.15 on 2026-12-27, in a debug build and as a normal user: 19 Rust tests passed, 17 of them new. 30 more runs, 6 at a time, passed too. The tests also pass on Linux with both versions (run 52312358011).

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E02-REQ-01 | `Direction::wait` in `src/channels/wait.rs` | `a_timeout_ends_the_wait_on_time`, `returns_what_already_arrived_even_without_time_to_wait`, `no_timeout_and_an_endless_one_wait_for_data`, `an_impossible_timeout_is_a_value_error` | Pass |
| E02-REQ-02, INV-3 | `Direction::wait` | `a_signal_handler_that_raises_ends_the_wait` | Pass |
| E02-REQ-03, INV-2 | `Direction::wait` | `other_python_threads_run_during_the_wait` | Pass |
| E02-REQ-04 | `Direction::close` | `close_ends_a_wait_in_another_thread_and_releases_the_file`, `a_signal_handler_may_close_the_channel_that_its_thread_waits_for`, `a_closed_channel_stays_closed` | Pass |
| E02-REQ-05 | `Direction::wait` | `other_signals_do_not_change_the_timeout` | Pass |
| E02-REQ-06 | `Direction::take` | `a_busy_receiver_counts_against_the_timeout`, `a_signal_handler_ends_the_wait_for_a_busy_receiver`, `a_waiting_thread_gets_a_receiver_that_becomes_free` | Pass |
| AD-8 | `src/channels/errors.rs`, `src/pnet/_errors.py` | `a_system_error_keeps_its_number_and_its_subclass`, `an_error_from_pnet_without_a_number_keeps_its_text`, `a_closed_channel_is_an_os_error_with_a_message`, `a_failed_step_raises_and_leaves_the_channel_open` | Pass |

The loop was broken on purpose in 8 ways, such as leaving out the signal check or keeping the GIL. The tests caught 7, one of them only after a stricter check of the step length. The other changes nothing that a caller can see: a thread that waits for a busy receiver learns of the close one step later.

## Rulings

- Ruling: a thread holds the receiver only during a step, not for its whole call - otherwise a signal handler that closes the channel would wait for its own thread forever - several waiting threads take turns, and any of them may get the next packet.
- Ruling: `close` waits until the file is released, up to 100 ms - the caller can open the same resource right after it - none known.
- Ruling: an infinite timeout, or one too long for the clock, waits without limit - nobody can tell the difference - none known.
- Ruling: `ChannelClosedError` is a Python class - PyO3 0.30.1 crashes when it frees an object of a Rust class that extends `OSError`, and an exception from its `create_exception!` is missing in the type stub - Rust imports `pnet._errors` when the first channel is closed. `PacketError` extends `ValueError` and is not affected: 20,000 objects were created and freed on Python 3.12, 3.13 and 3.15.
- Ruling: CI sets `PYTHONHOME` for the Rust tests - an embedded Python does not find the standard library of an interpreter that uv installed - none known.

## Review

Level: low, one inline pass. No defects found.
