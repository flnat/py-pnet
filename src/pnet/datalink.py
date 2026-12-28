"""List the network interfaces of this computer.

>>> for interface in interfaces():
...     print(interface.name, *interface.ips)
lo 127.0.0.1/8 ::1/128
eth0 192.0.2.7/24
"""

from pnet._core import NetworkInterface, interfaces

__all__ = ["NetworkInterface", "interfaces"]
