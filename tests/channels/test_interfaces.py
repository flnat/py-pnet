import copy
import json
import os
import pickle
import re
import shutil
import socket
import subprocess
import sys
from dataclasses import dataclass
from ipaddress import ip_interface
from typing import Any

import pytest

from pnet._core import _load_interface
from pnet.datalink import NetworkInterface, interfaces

LINUX = sys.platform == "linux"
TOOL = ["ip", "-json", "address"] if LINUX else ["ifconfig", "-a"]
NO_ADDRESS = "00:00:00:00:00:00"


@dataclass
class Expected:
    flags: set[str]
    ips: set[str]
    mac: str | None


def from_ip(output: str) -> dict[str, Expected]:
    return {
        link["ifname"]: Expected(
            set(link["flags"]),
            {f"{ip['local']}/{ip['prefixlen']}" for ip in link["addr_info"]},
            link.get("address"),
        )
        for link in json.loads(output)
    }


def from_ifconfig(output: str) -> dict[str, Expected]:
    found = {}
    for block in re.split(r"^(?=\w)", output, flags=re.MULTILINE)[1:]:
        name, flags = re.findall(r"^(\S+): flags=\w+<(.*?)>", block)[0]
        ips = {
            f"{ip}/{int(mask, 16).bit_count()}"
            for ip, mask in re.findall(
                r"inet (\S+) (?:--> \S+ )?netmask 0x(\w+)", block
            )
        } | {
            f"{ip}/{size}"
            for ip, size in re.findall(
                r"inet6 ([^\s%]+)\S* (?:--> \S+ )?prefixlen (\d+)", block
            )
        }
        mac = re.search(r"ether (\S+)", block)
        found[name] = Expected(set(flags.split(",")), ips, mac and mac[1])
    return found


@pytest.mark.skipif(not shutil.which(TOOL[0]), reason=f"needs {TOOL[0]}")
def test_agrees_with_the_tool_of_the_system() -> None:
    output = subprocess.run(TOOL, capture_output=True, text=True, check=True).stdout
    expected = from_ip(output) if LINUX else from_ifconfig(output)
    found = {interface.name: interface for interface in interfaces()}

    assert found.keys() == expected.keys()
    for name, interface in found.items():
        flags = expected[name].flags
        assert {str(ip) for ip in interface.ips} == {
            str(ip_interface(ip)) for ip in expected[name].ips
        }
        assert interface.is_up == ("UP" in flags)
        assert interface.is_loopback == ("LOOPBACK" in flags)
        assert interface.is_broadcast == ("BROADCAST" in flags)
        assert interface.is_multicast == ("MULTICAST" in flags)
        assert interface.is_point_to_point == ("POINTOPOINT" in flags)
        if LINUX:
            assert interface.is_lower_up == ("LOWER_UP" in flags)
            assert interface.is_dormant == ("DORMANT" in flags)
        else:
            assert interface.is_running == ("RUNNING" in flags)
        mac = expected[name].mac
        if LINUX:
            assert str(interface.mac or NO_ADDRESS) == (mac or NO_ADDRESS)
        elif interface.mac is not None:  # newer versions of macOS hide it
            assert str(interface.mac) == mac


def test_has_the_names_and_numbers_of_the_socket_module() -> None:
    found = [(interface.index, interface.name) for interface in interfaces()]
    assert sorted(found) == sorted(socket.if_nameindex())


def test_the_loopback_interface() -> None:
    (loopback,) = [i for i in interfaces() if i.is_loopback]
    assert loopback.name == ("lo" if LINUX else "lo0")
    assert loopback.is_up and loopback.is_running
    assert ip_interface("127.0.0.1/8") in loopback.ips
    assert loopback.mac is None
    assert loopback.flags & 1  # IFF_UP is 1 everywhere
    assert repr(loopback).startswith(f'<NetworkInterface "{loopback.name}" index=')
    if not LINUX:
        assert loopback.is_lower_up is None and loopback.is_dormant is None


def test_an_interface_is_a_value() -> None:
    first, second = interfaces()[0], interfaces()[0]
    assert first is not second
    assert first == second and hash(first) == hash(second)
    assert first != first.name
    with pytest.raises(TypeError):
        NetworkInterface()


def test_an_interface_can_be_copied() -> None:
    for interface in interfaces():
        assert copy.copy(interface) is copy.deepcopy(interface) is interface
        for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
            other = pickle.loads(pickle.dumps(interface, protocol))
            assert other == interface and repr(other) == repr(interface)
            assert (other.mac, other.flags) == (interface.mac, interface.flags)


MAC = bytes([2, 0, 0, 0, 0, 1])


@pytest.mark.parametrize(
    "name", [b"e", b"a-long-name-000", b"eth\xff"], ids=["short", "long", "not UTF-8"]
)
def test_every_possible_interface_can_be_copied(name: bytes) -> None:
    for mac in (None, MAC, bytes(6)):
        state = (name, 7, mac, ["192.0.2.1/24", "2001:db8::1/64"], 0xFFFF_FFFF)
        interface = _load_interface(*state)
        assert interface.name == os.fsdecode(name) and len(interface.ips) == 2
        assert bytes(interface.mac or b"") == (mac if mac == MAC else b"")
        assert interface.__reduce__()[1] == state
        assert pickle.loads(pickle.dumps(interface)) == interface


@pytest.mark.parametrize(
    "state",
    [
        (b"", 7, MAC, [], 0),
        (b"a-long-name-0000", 7, MAC, [], 0),
        (b"et\0", 7, MAC, [], 0),
        (b"eth0", 0, MAC, [], 0),
        (b"eth0", -1, MAC, [], 0),
        (b"eth0", 7, MAC[1:], [], 0),
        (b"eth0", 7, MAC, ["192.0.2.1/33"], 0),
        (b"eth0", 7, MAC, [5], 0),
        (b"eth0", 7, MAC, [], 1 << 32),
        ("eth0", 7, MAC, [], 0),
        (b"eth0", 7),
        (b"eth0", 7, MAC, "text", 0),
        (b"eth0", 7, 5, [], 0),
        (5, 7, MAC, [], 0),
    ],
)
def test_a_damaged_interface_is_refused(state: Any) -> None:
    text = "^the network interface cannot be loaded, because the pickle is damaged or"
    with pytest.raises(ValueError, match=text) as caught:
        _load_interface(*state)
    assert caught.value.__cause__ is None  # it would name a type from Rust


@pytest.mark.skipif(not LINUX, reason="macOS lists interfaces without a file")
def test_a_failed_system_call_is_an_os_error() -> None:
    """pnet returns an empty list if it can't open a socket."""
    code = """
import errno, os, resource
from pnet.datalink import interfaces

interfaces()
next_file = os.dup(0)
os.close(next_file)
resource.setrlimit(resource.RLIMIT_NOFILE, (next_file, next_file))
try:
    interfaces()
except OSError as error:
    assert error.errno == errno.EMFILE, error
else:
    raise SystemExit("no error")
"""
    result = subprocess.run([sys.executable, "-c", code], capture_output=True)
    assert result.returncode == 0, result.stderr
