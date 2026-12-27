---
title: "Developers list network interfaces"
ticket: 2
status: built
interactive: false
review: "low"
baseline_revision: "d8ffee2"
---

# Developers list network interfaces: result

## Verification & AC Proof

Tests ran on macOS arm64 with Python 3.12 on 2026-12-27, in a debug build and as a normal user: 22 Rust tests and 808 Python tests passed. 2 Python tests only run on Linux. The Mac has 24 interfaces, among them tunnels and bridges.

| ID | Implementation | Executed Test / Command | Observed Result |
|---|---|---|---|
| E02-REQ-07 | `src/channels/interface.rs`, `src/pnet/datalink.py` | `test_agrees_with_the_tool_of_the_system`, `test_has_the_names_and_numbers_of_the_socket_module`, `test_the_loopback_interface`, `an_interface_that_is_gone_is_not_listed` | Pass on macOS. Linux is checked in CI. |
| E02-REQ-07 | `interfaces` in `src/channels/interface.rs` | `test_a_failed_system_call_is_an_os_error` | Runs only on Linux, in CI |
| E02-REQ-08 | `NetworkInterface::mac` | `a_missing_or_hidden_hardware_address_is_none` | Pass |
| INV-6 | `src/pnet/_core.pyi` | `mypy --strict`, stub regenerated | Pass |
| AD-11 | `parity/extract.py`, `parity/status.toml` | `tests/test_parity.py` | Pass. The inventory now holds pnet's sender and receiver traits and the 5 transport iterators, all pending. |

## Rulings

- Ruling: an empty list from pnet raises `OSError` - pnet hides a failed system call this way, and every computer has a loopback interface - none known.
- Ruling: an interface with index 0 is left out - it disappeared while pnet looked it up, and Linux would take 0 for all interfaces - none known.
- Ruling: `is_lower_up` and `is_dormant` are `None` on macOS instead of missing - the type stub stays the same on both systems - none known.
- Ruling: IPv6 link-local addresses come without their zone, such as `%eth0` - pnet drops it, and the interface itself says the same - none known.
- Ruling: `packets::declare` is now visible inside the crate - channels need its tuple and byte types - `src/packets/mod.rs` belongs to the other session.

## Known gap

pnet reads 6 bytes of every hardware address on Linux. Tunnels such as SIT and GRE have 4 bytes and InfiniBand has 20, so `mac` would be wrong there. This follows from the source only. A test needs root to create a tunnel, so S3 confirms and corrects it.

## Review

Level: low, one inline pass. No defects found.
