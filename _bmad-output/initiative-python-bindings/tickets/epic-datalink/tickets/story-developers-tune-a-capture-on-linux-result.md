---
title: "Developers tune a capture on Linux"
ticket: 5
status: done
interactive: false
review: "independent"
baseline_revision: "c12a00e"
---

# Developers tune a capture on Linux: result

## Verification & AC Proof

The tests that need root ran on GitHub's Linux machines with Python 3.12 and 3.15 on 2026-12-28, in a network of their own, at commit 386f398: 33 tests of `test_datalink.py` passed. The two rows marked with "later" have tests that came after the review. They passed at commit 851183d (run 52312358011): 34 tests of `test_datalink.py` passed and 6 were skipped, with both Python versions. On macOS, 29 tests of `test_datalink.py` passed as root at commit 851183d, in attempt 2 of run 52312357987, among them all 8 tunnel tests. Pull request #34 was merged as d438375.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E02-REQ-17 | `Link` in `src/channels/datalink/linux.rs` and `macos.rs`, `with_header` and `without_header` in `src/channels/datalink.rs` | `test_a_received_packet_gets_a_link_header`, `test_a_sent_packet_loses_its_link_header`, `only_known_link_types_are_supported` | Pass on a `tun` interface of Linux |
| E02-REQ-17, macOS | `Link::complete` and `Link::prepare` in `src/channels/datalink/macos.rs` | `each_link_type_has_its_own_frames` without root, the two tests above on `utun` interfaces of the types `DLT_RAW` and `DLT_NULL` | Pass on both types |
| E02-REQ-17, SIT tunnel | `unknown_link` | `test_a_tunnel_has_no_hardware_address` | Pass |
| E02-REQ-20 | `LinuxOptions`, `Fanout` in `src/channels/datalink/options.rs` | `test_promiscuous_mode_is_on_until_the_channel_closes`, `test_an_ethertype_receives_only_its_payloads`, `test_a_group_receives_each_frame_once`, `test_linux_gets_the_options_of_a_group` | Pass. Later: what does not fit into a group, and VLAN tags with an `ethertype`. |
| E02-REQ-21 | `LinuxOptions::new` | `test_an_option_that_only_linux_has_is_an_error` | Pass |
| E02-REQ-22 | `duplicate` | `test_a_socket_of_the_caller_stays_open`, `test_a_socket_of_root_works_without_root` | Pass. Later: `test_the_example_without_root_gives_up_every_right`. |
| INV-1 | `LinuxOptions`, `Fanout` in `src/channels/datalink/options.rs` | `test_wrong_options_are_refused`, `test_a_fanout_keeps_its_values` | Pass. The first one runs only on Linux. |
| E02-REQ-23 | `parity/status.toml` | `python -m parity.check` | Nothing is pending: 36 of 36 packet types and both kinds of channels are bound |

## Rulings

- Ruling: a channel with an `ethertype` only receives - pnet sends the packet to the hardware address of the sending interface, which a throwaway test in CI confirmed - users open a second channel to send.
- Ruling: `ethertype` starts at 0x600 - smaller numbers are sizes or mean "all" for Linux - none known.
- Ruling: `promiscuous` stays on by default - it is pnet's default and that of most capture tools - the docs say how to turn it off.
- Ruling: interfaces of every other link type raise `NotImplementedError` - some have a header of their own, others, such as SIT tunnels, carry bare IP packets under another number, and only a test on each could tell - PPP, InfiniBand, GRE and SIT interfaces work only with an `ethertype`.
- Ruling: WireGuard counts as an interface without a link header - it has the same link type as `tun` - no test opens a WireGuard interface.

## Review

An independent review of 45ea227 found no defect in the code. It asked for clearer texts, for an example that also gives up the groups of root, and for a test of the link types without root. All of it is done.
