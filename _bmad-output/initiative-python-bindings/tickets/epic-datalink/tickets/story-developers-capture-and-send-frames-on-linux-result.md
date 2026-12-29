---
title: "Developers capture and send frames on Linux"
ticket: 3
status: done
interactive: false
review: "low"
baseline_revision: "57f817b"
---

# Developers capture and send frames on Linux: result

## Verification & AC Proof

The tests that need root ran on GitHub's Linux machines with Python 3.12 and 3.15 on 2026-12-27, in a network of their own: 17 tests of this story passed. Without root, 26 Rust tests and 860 Python tests passed on macOS arm64.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E02-REQ-09, E02-REQ-12 | `src/channels/datalink.rs`, `src/channels/datalink/linux.rs` | `test_a_frame_arrives_unchanged_in_both_directions`, `test_vlan_tags_stay_in_the_frame` | Pass |
| E02-REQ-10 | `InterfaceInput::find` | `test_an_unknown_interface_is_an_os_error`, `test_a_failed_open_releases_its_socket` | Pass |
| E02-REQ-11, INV-5 | `packet_socket` | `test_a_normal_user_gets_a_permission_error` | Pass |
| E02-REQ-13 | `DatalinkChannel::__next__` | `test_iterating_ends_when_the_channel_is_closed` | Pass |
| E02-REQ-14 | `DatalinkChannel::close` | `test_a_closed_channel_releases_its_socket` | Pass |
| E02-REQ-15 | Default of `read_buffer_size` | `test_the_longest_frame_arrives_whole` | Pass |
| E02-REQ-16 | `Receiver::receive` | `test_an_interface_that_goes_down_is_an_error` | Pass |
| E02-REQ-19, INV-1 | `DatalinkChannel::send` | `test_a_frame_without_a_whole_header_is_refused` | Pass |
| E02-REQ-24 | `.github/workflows/ci.yml`, `tests/channels/root.py` | `tests/channels/test_root.py`, CI step "Channel tests as root on Linux" | Pass. The transport work built this step. On `main`, the root tests passed on macOS with Python 3.12 and 3.15 at d438375 (run 52318355742, attempt 2) and at 75dcf5b (run 52323379657, attempt 5). After the merges of #27, #28, #32 and #36, GitHub had no macOS machine. The macOS jobs for #31 (run 52376509134) were still waiting for one when this was written. |
| INV-2, INV-3 | `src/channels/wait.rs` | `test_ctrl_c_ends_a_wait`, `test_threads_share_a_channel`, `test_a_timeout_ends_on_time` | Pass |
| INV-4 | `Receiver::receive` | `test_frames_stay_valid` | Pass |
| Hardware address, label | `src/channels/interface.rs` | `test_a_tunnel_has_no_hardware_address`, `test_a_label_is_not_an_interface`, `reads_only_hardware_addresses_with_6_bytes` | Pass. Without the corrections, both tests failed in CI. |

## Rulings

- Ruling: py-pnet opens the packet socket and receives on it, pnet binds it and sends - pnet's own receiver lost the VLAN tag in a test - a new pnet release could make this unnecessary (AD-13).
- Ruling: `read_buffer_size` counts the VLAN tag - `receive` never returns more bytes than the caller asked for - none known.
- Ruling: `send` has a timeout too - sending can block, and transport channels have the same argument - it was not in the plan.
- Ruling: a frame longer than `read_buffer_size` is cut off without an error - capture tools use this to read only headers, and the default is larger than any frame of the loopback interface - Linux can be set up to join received IPv6 frames into larger ones, and those would be cut off.
- Ruling: an address whose label is a free text without the name of its interface is not listed - the system gives no index for it - the tool `ip` refuses such labels.

## Review

Level: low, one inline pass. No defects found.
