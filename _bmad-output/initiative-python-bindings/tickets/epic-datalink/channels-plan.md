---
title: "Plan for the network channels (E02 and E03)"
status: accepted
created: 2026-12-27
sources:
  - epic-datalink.md
  - ../epic-transport/epic-transport.md
  - ../../arch-spine-python-bindings/arch-spine-python-bindings.md
---

# Plan for the network channels (E02 and E03)

The maintainer agreed to this plan on 2026-12-27, with all five recommendations under [Decisions](#decisions-of-the-maintainer). The stories are in the two epic files.

## Python API

### List interfaces

```python
from pnet import datalink

for interface in datalink.interfaces():
    print(interface.name, interface.index, interface.mac, interface.ips)

loopback = next(i for i in datalink.interfaces() if i.is_loopback)
```

- `ips` holds `IPv4Interface` and `IPv6Interface` objects from `ipaddress`, so address and prefix stay together.
- `is_up`, `is_loopback`, `is_broadcast`, `is_multicast`, `is_point_to_point` and `is_running` are properties, as in `ipaddress`.
- `is_lower_up` and `is_dormant` are `None` on macOS, which doesn't report them.
- `mac` is `None` if the interface has no hardware address, or if macOS hides it (finding 5).

### Capture and send frames

```python
from pnet.packet import Ethernet

with datalink.open_channel("eth0") as channel:
    channel.send(frame)  # bytes or a packet
    try:
        data = channel.receive(timeout=2.0)  # bytes
    except TimeoutError:
        print("nothing came")
    else:
        print(Ethernet.parse(data))

    for data in channel:  # ends when another thread closes the channel
        print(len(data))
```

Every option:

```python
channel = datalink.open_channel(
    "eth0",  # a name or a NetworkInterface
    read_buffer_size=131_072,
    promiscuous=True,  # Linux
    ethertype=EtherType.IPV4,  # Linux: only this protocol, without the link header
    fanout=datalink.Fanout(  # Linux: share the frames between several channels
        group_id=7, type=datalink.FanoutType.HASH, defrag=True, rollover=False
    ),
    socket_fd=sock.fileno(),  # Linux: use a socket that a privileged process opened
)
channel.closed  # False
channel.close()
```

### Send and receive over a raw transport

```python
from pnet import transport
from pnet.packet import ICMPEchoReply, ICMPEchoRequest, IPProtocol

with transport.open_channel(IPProtocol.ICMP) as channel:
    channel.send(ICMPEchoRequest(identifier=7, sequence_number=1), "192.0.2.1")
    data, source = channel.receive(timeout=2.0)
    print(source, ICMPEchoReply.parse(data))

transport.open_channel(IPProtocol.ICMPV6, version=6)
transport.open_channel(IPProtocol.UDP, whole_packets=True)  # IPv4 header included

channel = transport.open_channel(IPProtocol.UDP, ttl=1, ecn=transport.ECN.ECT0)
channel.set_ttl(2)
channel.set_ecn(transport.ECN.NOT_ECT)
channel.fileno()
```

### Rules for both

| Case | Result |
|---|---|
| `timeout=None` | Waits without limit. Ctrl-C still works. |
| Timeout passed | `TimeoutError` |
| `receive` or `send` on a closed channel | `ChannelClosedError` |
| Channel closed while a loop iterates | The loop ends |
| No right to open a channel | `PermissionError` with its `errno` |
| Unknown interface name | `OSError` with `ENODEV` |
| A Linux-only option on macOS | `NotImplementedError` that names the option, as `os` functions do |
| A frame shorter than its header | `PacketError` |
| `whole_packets=True` with `version=6` | `ValueError`; pnet has no such channel |

On macOS, a datalink timeout can end up to 0.02 seconds late, because pnet fixes its own timeout when the channel opens. The wait loop therefore wakes up every 0.02 seconds there. All other timeouts are exact.

### Options that are left out

| pnet option | Reason |
|---|---|
| `Config.read_timeout`, `Config.write_timeout` | Replaced by the timeout of each call |
| `Config.write_buffer_size` | Used only by pnet's `build_and_send`. `send` takes a finished frame. |
| `DataLinkSender.build_and_send` | Saves a copy in Rust. From Python it would call back for each frame and be slower. |
| `Config.bpf_fd_attempts` | macOS allows 256 devices, and pnet already tries 1000 |
| `NetworkInterface.description` | Always empty on Linux and macOS |
| `FanoutType.CBPF`, `FanoutType.EBPF` | pnet can't attach the filter program they need. Without one, Linux gives every frame to the first channel. |
| `TransportReceiver.buffer` | An internal buffer. Each received packet is a copy (AD-3). |
| `next_with_timeout()` and the typed iterators | Replaced by `receive` (AD-7, findings 6 to 8) |

`DataLinkSender`, `DataLinkReceiver` and the iterators are missing in `parity/pnet.json`. The first channel story that touches parity adds them to `parity/extract.py` and `parity/pnet.json`, so that the parity test covers these exclusions.

## Tests

### Where tests run

| Tests | Where | When | Root |
|---|---|---|---|
| Wait loop, options, errors, macOS corrections on recorded bytes, interface list, `PermissionError` | Linux and macOS | As today: Linux on every pull request, macOS after a merge | No |
| Channels on Linux | A step in the existing `test` job | Every pull request | Yes, in a separate network |
| Channels on macOS | A step in the existing macOS `test` job | After a merge | Yes |
| Channels on macOS | A separate workflow that is not a required check | Pull requests that change channel code | Yes |

GitHub's Linux and macOS machines allow `sudo` without a password and are thrown away after each job. The Linux step needs no change to the ruleset, because `test` is already required. macOS runners are often unavailable, so they never hold up a pull request.

### Which interfaces they use

**Linux:** the tests run in their own network namespace, which has no connection to any real network:

```sh
sudo unshare --net "$PWD/.venv/bin/python" -B -m pytest -p no:cacheprovider -m privileged tests/channels
```

The test creates a virtual cable (`veth` pair) inside it. Linux removes everything when the process ends, even after a crash. The tests refuse to start if they find an interface other than `lo`, so they can't run on a real network by mistake.

**macOS:** there are no network namespaces. The tests use `lo0` and a pair of virtual interfaces (`feth`) that they create and remove. They never open another interface.

Not tried yet: whether `feth` works on GitHub's macOS machines. The macOS story starts with that. If it doesn't work, macOS is tested on `lo0` only.

### The maintainer's Mac

Nothing has to run as root there. The alternatives:

| Choice | Command | What it changes |
|---|---|---|
| **CI only** (recommended) | None | Nothing |
| A check by hand before a release | `sudo .venv/bin/python -B -m pytest -p no:cacheprovider -m privileged tests/channels` | Runs the test code as root. Creates `feth70` and `feth71` and removes them. After a crash: `sudo ifconfig feth70 destroy; sudo ifconfig feth71 destroy`. |
| Linux tests on the Mac | The Linux command in a podman container | Uses the podman machine that is already running. Tests no macOS code. |
| Open `/dev/bpf*` to normal users | Not recommended | Every program could read all network traffic |

The firewall of this Mac runs in stealth mode and drops pings to itself; the system's own `ping 127.0.0.1` fails too. The ping test therefore skips there and runs in CI. The other transport tests use protocol 253, which is reserved for experiments.

### What the tests must allow for

| | Linux loopback | macOS loopback |
|---|---|---|
| Copies of each frame | 2 in other channels, one leaving and one arriving. pnet drops the information which is which. A channel doesn't receive what it sent on its way out, so it gets 1. | 1 |
| Link header | Real Ethernet header, all zero addresses | None. pnet invents one, with the wrong size (finding 2). |
| Sending IPv6 frames | Works | Not possible. macOS treats every frame that pnet writes as IPv4. |
| Echo requests on a raw ICMP socket | Delivered, as well as the reply | Not delivered, only the reply |
| TCP and UDP on a raw socket | Delivered | Never delivered |

## Findings in pnet 0.35.0

"Confirmed" means that pnet's own code ran in a throwaway program without root on macOS 27.2.1. "Read" means that it follows from the source of pnet and of the kernel.

| # | Finding | Status | Effect | Plan |
|---|---|---|---|---|
| 1 | On macOS, pnet ends the process if the channel's file number is 1024 or higher. `FD_SET` panics where Rust can't unwind. | Confirmed for `FD_SET(1500)` | The panic guard can't catch it (INV-1) | Open a file of our own first, and raise `OSError` with `EMFILE` if its number is too high. Another thread could still open a file in between. |
| 2 | On macOS loopback, received frames start with 12 invented bytes instead of 14 | Confirmed with the receive code of `bpf.rs` | `Ethernet.parse` returns a wrong payload | Ask the system for the link type through a file of our own, then add the missing EtherType |
| 3 | On macOS without root, pnet reports "file not found" instead of "permission denied" | Confirmed | Breaks INV-5 | The file of our own reports the right error. Fixed in libpnet's `main`, not released. |
| 4 | An interface with index 0 makes a Linux channel listen on **all** interfaces, unless it is promiscuous | Read | A vanished interface leaks other traffic | `interfaces()` never returns index 0, and only it creates interfaces |
| 5 | macOS reports every hardware address as `02:00:00:00:00:00`. A system call without pnet does the same. | Confirmed | Frames would get a wrong source address | Return `None`, and say so in the docs |
| 6 | On macOS, whole IPv4 packets lose the header size from `total_length`, because pnet compares with the size of its buffer. The "don't fragment" flag is lost too. | Confirmed with a recorded reply: 6 of 26 payload bytes left | Wrong data. This is the parked item. | Receive the bytes ourselves and correct both fields |
| 7 | The typed iterators panic on a packet shorter than its header, a header length beyond the data, or a small buffer | Confirmed | Remote bytes raise a panic | Don't use them (AD-7) |
| 8 | `next_with_timeout` waits forever for a timeout below 1 microsecond, prints to stderr on errors, and restarts after each signal | First part confirmed, known as libpnet issue 671; the rest read | Ctrl-C and timeouts fail | Use our own wait loop |
| 9 | If setting TTL or ECN fails, pnet closes the socket and closes the same number again later | Read. On Linux, `ttl=0` triggers it. | Can close a file that another thread just opened. This is the parked item. | Set both options ourselves on the open socket, and refuse a TTL of 0 |
| 10 | `transport_channel_with` can't be called, because its `Config` has a private field | Confirmed | None | Offer `ttl` as an argument of `open_channel` |
| 11 | Sending has no time limit by default in both channel types | Read | `send` ignores Ctrl-C | Use the wait loop for sending too |
| 12 | If a Linux interface goes down, pnet reports "Unexpected poll event" without an error number, on every call | Read | Unclear error | Solved by finding 20: receiving ourselves returns the system's own error, `ENETDOWN` |
| 13 | Frames larger than the 4096-byte buffer are cut off without an error. Loopback allows 65536 on Linux and 16384 on macOS. | Read | Wrong data | Use 131072 bytes by default, and allow 64 to 524288 |
| 14 | `promiscuous` does nothing on macOS, although it is on by default | Read | The user believes that it works | Raise `NotImplementedError` if passed |
| 15 | Sending with `ethertype` on Linux addresses the frame to the sending interface itself | Confirmed on a virtual cable | Nobody else receives it | Offer it for receiving only: `send` raises `NotImplementedError` |
| 16 | pnet drops the zone of IPv6 addresses such as `fe80::1%eth0` | Read | Link-local targets can't be reached | Raise `ValueError` for now |
| 17 | pnet closes a passed `socket_fd`, even if opening fails | Read | Surprises the owner of the socket | Give pnet a duplicate |
| 18 | On macOS loopback, a frame under 14 bytes panics when sent | Read | Caught by the guard, unclear error | Check the size first |
| 19 | pnet reads 6 bytes of every hardware address, whatever its size. SIT and GRE tunnels on Linux have 4 bytes, InfiniBand has 20. On macOS, pnet reads past the end of an entry without an address if the name has 7 characters or more. | Confirmed on Linux: a SIT tunnel got `c0:00:02:01:00:00`, its IP address. Read for macOS. | Wrong hardware address | Take the address and its size from the system, and return `None` for other sizes |
| 20 | On Linux, a received frame lacks its outer VLAN tag. Linux takes the tag out and reports it separately, and pnet doesn't ask for it. | Confirmed: 4 bytes were missing | Wrong data | Receive frames ourselves on the socket that pnet uses, and put the tag back |
| 21 | On Linux, an address with a label such as `eth0:1` is listed as an interface of its own | Confirmed | An interface that doesn't exist, and an address missing from the real one | Merge entries with the same index |
| 22 | On macOS, pnet opens its file without `O_CLOEXEC` | Read | A program started with `close_fds=False` could read the frames too | None: pnet hides the file. Python's `subprocess` closes it by default. |
| 23 | pnet takes every link type except `DLT_NULL` on macOS for Ethernet, and every interface on Linux. `ipsec` interfaces, some `utun` interfaces of macOS, and `tun` and WireGuard interfaces of Linux deliver bare IP packets. | Confirmed for `tun` and for a `utun` interface of type `DLT_RAW` | IP packets would look like Ethernet frames, and sending would put an Ethernet header into the tunnel | Ask the system for the link type on both systems. Add and remove the header for bare IP packets, and raise `NotImplementedError` for every type that is not known. |
| 24 | `pnet_sys` has the number 1 for `IP_TOS` on every Unix system. On macOS, 1 is `IP_OPTIONS`, and `IP_TOS` is 3. | Confirmed with option 1 on a UDP socket: macOS refuses the values of `Ect0` and `CE` with `EINVAL`, and takes those of `NotEct` and `Ect1` as IP options | For IPv4 on macOS, pnet's `set_ecn` never sets the ECN value. After an error it also closes the socket (finding 9). | Set the option ourselves, with the number from `libc` |

**`Send`:** both halves of a datalink channel are `Send`, and the transport types are `Send` and `Sync`. The compiler confirmed it. A lock around each datalink half is enough for PyO3, which AD-6 asks for anyway.

## Changes to the architecture

The architecture spine contains these changes:

- **AD-7:** receive with `pnet_sys::recv_from` on the channel's socket, instead of pnet's iterator macro. The macro contains findings 6 and 7.
- **AD-8:** add `NotImplementedError` for an option that the system doesn't have.
- **AD-6:** the loop also covers sending.
- **Stack:** `libc` becomes a direct dependency. It is already in `Cargo.lock`.

## Decisions of the maintainer

| # | Question | Decision |
|---|---|---|
| 1 | May CI run the channel tests as root on GitHub's machines? | Yes |
| 2 | Should root tests also run on your Mac? | No, CI only |
| 3 | What should a Linux-only option do on macOS? | Raise an error |
| 4 | What should `receive` return? | Plain bytes, which you parse with the class you choose |
| 5 | How do we handle pnet's bugs? | Correct them in py-pnet. Nothing is reported to libpnet for now. |
