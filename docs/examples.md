# Example scripts

Complete programs that need only py-pnet and Python. They are in the [`examples`](https://github.com/flnat/py-pnet/tree/main/examples) directory of the repository.

## Write a capture file

Builds a DNS query and a TCP SYN, and saves them as a [capture file](captures.md) that Wireshark and tcpdump can open.

```console
$ python write_pcap.py demo.pcap
Wrote 2 packets to demo.pcap
```

```python title="examples/write_pcap.py"
--8<-- "examples/write_pcap.py"
```

## Read a capture file

Prints one line for each packet of a [capture file](captures.md). Try it on the file from above, or on your own capture from `tcpdump -w capture.pcap`.

```console
$ python read_pcap.py demo.pcap
192.0.2.1:50000 > 192.0.2.53:53 UDP 29 bytes
192.0.2.1:50001 > 198.51.100.7:443 TCP SYN
```

```python title="examples/read_pcap.py"
--8<-- "examples/read_pcap.py"
```

## Ping a host

Sends real packets, through a socket from Python's standard library. It needs no root on macOS and on most Linux systems. If Linux answers `Permission denied`, your group is not in the `net.ipv4.ping_group_range` setting.

```console
$ python ping.py 1.1.1.1
1.1.1.1 answered 1 in 10.4 ms
1.1.1.1 answered 2 in 10.1 ms
1.1.1.1 answered 3 in 10.3 ms
```

```python title="examples/ping.py"
--8<-- "examples/ping.py"
```

## Trace the route to a host

Shows the routers on the way, through [raw IP channels](channels.md). It needs root, or less than that on Linux: see [Root and permissions](channels.md#root-and-permissions). Routers that don't answer are normal. If a router can't pass the packets on, its line ends with "unreachable" and the [ICMP code](reference.md#pnet.packet.ICMPDestinationUnreachableCode), and the script stops.

`sudo python` often finds another Python than the one of your virtual environment. The command below passes on the right one.

```console
$ sudo "$(command -v python)" traceroute.py 10.0.2.2
 1 10.0.1.1
 2 10.0.2.2
```

```python title="examples/traceroute.py"
--8<-- "examples/traceroute.py"
```
