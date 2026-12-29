# Raw IP channels

`pnet.transport` sends and receives the packets of one IP protocol, such as ICMP. The system adds the IP header, and you build the rest with the classes from `pnet.packet`.

You need root, or less than that on Linux. [Root and permissions](#root-and-permissions) shows how to get the right. Without it, `open_channel` raises `PermissionError`.

## Ping a host

```python
import os
import time

from pnet import transport
from pnet.packet import ICMPEchoReply, ICMPEchoRequest, ICMPType, IPProtocol

# Tells our replies apart from those for other programs.
identifier = os.getpid() % 65536


def receive_reply(channel, kind, packet_class, timeout=2.0):
    """Wait for the reply to our own request, and skip all other packets."""
    deadline = time.monotonic() + timeout
    while (left := deadline - time.monotonic()) > 0:
        data, source = channel.receive(left)
        # A ping has 8 bytes before its payload.
        if len(data) >= 8 and data[0] == kind:
            reply = packet_class.parse(data)
            if reply.identifier == identifier:
                return reply, source
    raise TimeoutError


request = ICMPEchoRequest(identifier=identifier, sequence_number=1, payload=b"hello")

with transport.open_channel(IPProtocol.ICMP) as channel:
    channel.send(request, "127.0.0.1")
    reply, source = receive_reply(channel, ICMPType.ECHO_REPLY, ICMPEchoReply)

print(source, reply.sequence_number, reply.payload)  # 127.0.0.1 1 b'hello'
```

The loop is there because a channel gets **every** packet of its protocol that reaches the computer, also those for other programs. macOS makes [exceptions](#limits). When you ping your own computer on Linux, you also get your own request. The deadline is there because each call of `receive` has its own timeout, so other packets would extend the wait.

For IPv6, use `ICMPv6EchoRequest`. The system fills in the checksum of ICMPv6:

```python
from pnet.packet import ICMPv6EchoReply, ICMPv6EchoRequest, ICMPv6Type

with transport.open_channel(IPProtocol.ICMPV6, version=6) as channel:
    channel.send(ICMPv6EchoRequest(identifier=identifier, sequence_number=2), "::1")
    reply, source = receive_reply(channel, ICMPv6Type.ECHO_REPLY, ICMPv6EchoReply)

print(source, reply.sequence_number)  # ::1 2
```

For TCP and UDP, fill in the checksum yourself with [`with_checksum`](guide.md#checksums).

## Root and permissions

This section also applies to [channels for Ethernet frames](recipes.md#capture-and-send-frames). A program that may open channels can read the traffic of the whole computer, and send packets in the name of other computers. So give this right only to programs that need it.

**On macOS**, start your script as root. Name the Python of your environment, because `sudo python` starts another one:

```sh
sudo .venv/bin/python script.py
```

Wireshark can install a helper with the name ChmodBPF. It gives the members of the group `access_bpf` access to the devices for Ethernet frames, so they should be able to use `pnet.datalink` without root. This is not tested. They can then read the traffic of the whole computer with every program. `pnet.transport` still needs root.

**On Linux**, this works too, but the capability `CAP_NET_RAW` is enough. This starts one script with it, as your own user and without any other right of root:

```sh
sudo setpriv --reuid "$(id -u)" --regid "$(id -g)" --init-groups --inh-caps +net_raw --ambient-caps +net_raw .venv/bin/python script.py
```

For a service of systemd, add `AmbientCapabilities=CAP_NET_RAW` next to `User=` in its unit file. In both cases, every program that the script starts has the right too.

In a container, root needs the capability too. Docker grants it by default, and Podman with `--cap-add NET_RAW`. In a Docker container, any other user gets it only if the image has an interpreter with the capability, as shown below. `--cap-add` alone is not enough for them.

You can also give the capability to an interpreter, so that you don't need `sudo` each time. Create a new environment for this, with a copy of the interpreter:

```sh
python3 -m venv --copies .venv
.venv/bin/pip install py-pnet
sudo setcap cap_net_raw+ep .venv/bin/python
```

Then start your script with `.venv/bin/python`. `python3` next to it is another copy, without the right. Programs that the script starts don't have the right either, unless they use this interpreter again.

Without `--copies`, `python` is only a link to an interpreter that other environments use too. The same is true for environments from uv. `setcap` refuses such a link. Don't use the path behind it instead: then every script of every user may open channels.

!!! warning "The interpreter runs every script"

    Everyone who may start this interpreter can then open channels, with any script. The right also goes to every package that a script imports.

    `chmod 700 .venv` lets only you into the environment. `sudo setcap -r .venv/bin/python` takes the right away again.

## Wait for packets

- `receive(timeout=2.0)` raises `TimeoutError` if nothing arrives in 2 seconds. `receive()` waits without a limit.
- Ctrl-C ends every wait.
- `for data, source in channel:` yields packets until another thread closes the channel.
- After `close`, or after the `with` statement, `send` and `receive` raise `ChannelClosedError`.
- `selectors` and `select` accept channels, so one thread can wait for several.

## Trace a route

Each router on the way takes 1 off the TTL of a packet. The one that reaches 0 drops the packet and tells the sender. A traceroute therefore sends one packet with a TTL of 1, one with 2, and so on.

`open_channel` takes a `ttl`, and `set_ttl` changes it later. The [traceroute script](examples.md#trace-the-route-to-a-host) uses two channels: one sends UDP packets, and the other receives the ICMP errors.

`ecn` and `set_ecn` work the same way, for the congestion notification.

## Send your own IPv4 header

With `whole_packets=True`, you send and receive IPv4 packets with their header:

```python
from pnet.packet import IPv4, IPv4Flags

packet = IPv4(
    source="127.0.0.1",
    destination="127.0.0.1",
    ttl=3,
    flags=IPv4Flags.DONT_FRAGMENT,
    next_level_protocol=IPProtocol.TEST1,
    payload=b"hello",
)

with transport.open_channel(IPProtocol.TEST1, whole_packets=True) as channel:
    channel.send(packet, "127.0.0.1")
    data, source = channel.receive(timeout=2.0)

received = IPv4.parse(data)
print(received.ttl, received.flags, received.payload)  # 3 2 b'hello'
```

The TTL and the ECN value come from the packet here, so `ttl`, `ecn`, `set_ttl` and `set_ecn` raise a `ValueError`. There is no such channel for IPv6.

The system treats some parts of the header in its own way:

- **Destination:** pass the address in the header to `send` too. If they differ, the header stays as it is. Linux then takes the route to the address that `send` gets, and macOS the one to the address in the header.
- **Checksum:** the system computes it again, so you can't send a wrong one.
- **Identification:** without the "don't fragment" flag, the system replaces a 0 with a number of its own.
- **Total length:** it is right unless you pass one yourself. Linux corrects a wrong one. macOS raises an `OSError` if it is larger than the packet.
- **Large packets:** Linux doesn't split a whole packet. One that is larger than the MTU of the network interface, often 1500 bytes, raises an `OSError`.

## Limits

- **macOS never delivers TCP or UDP** to a raw channel. You can send both.
- **macOS never delivers IPv4 echo requests** either. It answers them itself, so you can't wait for incoming pings there. You do get the replies to your own pings.
- macOS sends no packet with more than 8192 bytes by default. The system setting is `net.inet.raw.maxdgram`.
- IPv6 addresses with a zone, such as `fe80::1%eth0`, raise a `ValueError`. pnet can't pass the zone on, so you can't reach link-local addresses.
