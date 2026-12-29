---
title: "Channels work on a real network and on Linux arm64"
ticket: 5
status: done
interactive: false
review: "low"
baseline_revision: "aed3388"
---

# Channels work on a real network and on Linux arm64: result

## Verification & AC Proof

Pull request #43 ran the check on GitHub's machines on 2026-12-29 (run 52485718476) and was then closed without a merge. It installed 0.2.0a4 from PyPI and made sure that Python loaded this package. Each question needed to be asked only once.

| ID | System | Observed Result |
|---|---|---|
| E05-REQ-21 | Linux x86_64 | ARP through `pnet.datalink` after 0.4 ms, DNS through `pnet.datalink` after 4.9 ms, DNS through `pnet.transport` after 10.4 ms |
| E05-REQ-21 | Linux arm64 | The same after 3.6 ms, 2.0 ms and 15.2 ms |
| E05-REQ-21 | macOS arm64 | The same after 0.3 ms, 1.6 ms and 1.0 ms. `pnet.datalink` received the answer to the question that went out through `pnet.transport`. |
| E05-REQ-22 | All | The script sent 1 ARP request and 2 DNS questions for each system. A search of the logs found no address. The branch is deleted. |
| E05-REQ-26, INV-2, INV-3, INV-4, INV-5 | Linux arm64 | The root tests of `v0.2.0-alpha.4`, in a network of their own: 87 passed and 7 skipped with Python 3.12, and the same with 3.15 |

## Rulings

- Ruling: on Linux, the script asked the DNS server behind systemd's own service on the computer - the service answers on loopback, which is no real network - none known.
- Ruling: the script opened its channel on Linux without the promiscuous mode - it needs only frames for its own computer - the promiscuous mode is tested only on virtual interfaces.
- Ruling: the script took the hardware address of the Mac from `ifconfig` - a recent macOS hides it from programs - a user has to do the same.

## Findings

- GitHub had no machine for the first attempt on macOS. The second one started 11 minutes after it had ended, and got one.

## Not verified

- INV-5 for `pnet.transport` on Linux arm64. Its test runs only as a normal user, so it was not among these root tests. The root tests showed the `PermissionError` only for `pnet.datalink`.
- IPv6 and TCP on a real network, macOS on x86_64, and a network card that is not in a virtual machine.

## Review

Level: low, one inline pass by the author before the pull request opened.
