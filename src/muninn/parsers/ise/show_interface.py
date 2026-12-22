"""Parse ISE network interfaces in physical and Linux device formats."""

import re
from ipaddress import IPv4Interface
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ise.show_interface import ShowInterfaceResultWithNulls


class Interface(TypedDict):
    """Link flags, MTU, assigned addresses and error counters."""

    admin_up: bool
    running: bool
    mtu: int
    ipv4: NotRequired[list[str]]
    ipv6: NotRequired[list[str]]
    mac_address: NotRequired[str]
    rx_errors: NotRequired[int]
    rx_dropped: NotRequired[int]
    rx_overruns: NotRequired[int]
    rx_frame: NotRequired[int]
    tx_errors: NotRequired[int]
    tx_dropped: NotRequired[int]
    tx_overruns: NotRequired[int]
    tx_carrier: NotRequired[int]
    collisions: NotRequired[int]


class ShowInterfaceResult(TypedDict):
    """Interfaces keyed by device name."""

    interfaces: dict[InterfaceName, Interface]


_HEADER = re.compile(
    r"^[ \t]*(?:(GigabitEthernet\s*\d+(?:\.\d+)?)\s*\n|([\w.@-]+):)"
    r"[ \t]*flags=\d+<([^>]*)>\s+mtu\s+(\d+)",
    re.M,
)
_RX = re.compile(r"RX errors (\d+)\s+dropped (\d+)\s+overruns (\d+)\s+frame (\d+)")
_TX = re.compile(
    r"TX errors (\d+)\s+dropped (\d+)\s+overruns (\d+)"
    r"\s+carrier (\d+)\s+collisions (\d+)"
)


def _read_details(interface: Interface, body: str) -> None:
    """Collect all assigned addresses, including multiple IPv6 scopes."""
    for line in body.splitlines():
        line = line.strip()
        if match := re.match(r"inet (\S+)\s+netmask (\S+)", line):
            interface.setdefault("ipv4", []).append(
                str(IPv4Interface(f"{match[1]}/{match[2]}"))
            )
        elif match := re.match(r"inet6 (\S+)\s+prefixlen (\d+)", line):
            interface.setdefault("ipv6", []).append(f"{match[1]}/{match[2]}")
        elif match := re.match(r"ether (\S+)", line):
            interface["mac_address"] = match[1]
        elif match := _RX.fullmatch(line):
            interface["rx_errors"] = int(match[1])
            interface["rx_dropped"] = int(match[2])
            interface["rx_overruns"] = int(match[3])
            interface["rx_frame"] = int(match[4])
        elif match := _TX.fullmatch(line):
            interface["tx_errors"] = int(match[1])
            interface["tx_dropped"] = int(match[2])
            interface["tx_overruns"] = int(match[3])
            interface["tx_carrier"] = int(match[4])
            interface["collisions"] = int(match[5])


@register(OS.CISCO_ISE, "show interface")
class ShowInterfaceParser(
    BaseParser[ShowInterfaceResult, "ShowInterfaceResultWithNulls"]
):
    """Read physical, loopback, container bridge and virtual interfaces."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceResult:
        """Use UP for administration and RUNNING for operational state."""
        interfaces: dict[str, Interface] = {}
        headers = list(_HEADER.finditer(output))
        for index, header in enumerate(headers):
            name = "".join(header[1].split()) if header[1] else header[2]
            if name in interfaces:
                raise ValueError(f"Repeated interface: {name}")
            flags = header[3].split(",")
            interface = Interface(
                admin_up="UP" in flags,
                running="RUNNING" in flags,
                mtu=int(header[4]),
            )
            end = (
                headers[index + 1].start() if index + 1 < len(headers) else len(output)
            )
            _read_details(interface, output[header.end() : end])
            interfaces[name] = interface
        if not interfaces:
            raise ValueError("No ISE interfaces")
        return ShowInterfaceResult(interfaces=interfaces)
