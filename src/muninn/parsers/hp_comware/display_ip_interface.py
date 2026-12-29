"""Parse HP Comware 'display ip interface' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_comware._comware_fields import (
    blocks,
    cells,
    insert,
    lines,
    number,
    port,
)
from muninn.patterns import INTERFACE_NAME, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import InterfaceName, Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_comware.display_ip_interface import (
        DisplayIpInterfaceResultWithNulls,
    )


Counter = Annotated[str, SchemaDoc("Packet type as printed under ARP or ICMP.")]


class Traffic(TypedDict, total=False):
    """IP traffic counters in one direction."""

    packets: int
    bytes: int
    multicasts: int


class PacketInput(TypedDict, total=False):
    """Packet input total and breakdown."""

    packets: int
    counters: dict[Counter, int]


class Address(TypedDict, total=False):
    """Assignment printed beside an Internet address."""

    address_assignment: str


class Interface(TypedDict, total=False):
    """Protocol state, addresses, and packet statistics."""

    current_state: str
    line_protocol: str
    internet_addresses: dict[Prefix, Address]
    broadcast_address: str
    mtu_bytes: int
    input: Traffic
    output: Traffic
    ttl_invalid_packets: int
    arp: PacketInput
    icmp: PacketInput
    policy_routing: str
    route_map: str


class DisplayIpInterfaceResult(TypedDict):
    """IP interface details by name."""

    interfaces: dict[InterfaceName, Interface]


_HEADER = re.compile(rf"({INTERFACE_NAME}) current state\s*:\s*(.+)")
_ADDRESS = re.compile(rf"Internet Address is ({IPV4_PREFIX})(?: (.+))?")
_TRAFFIC = re.compile(
    r"(input|output) packets\s*:\s*(\S+), bytes\s*:\s*(\S+), multicasts\s*:\s*(\S+)"
)
_INPUT = re.compile(r"(ARP|ICMP) packet input number:\s*(\S+)")
_DETAIL = re.compile(r"\s+([^:]+):\s*(\S+)")
_PROPERTIES = (
    (r"Line protocol current state\s*:\s*(.+)", ("line_protocol",)),
    (r"Broadcast address\s*:\s*(\S+)", ("broadcast_address",)),
    (r"The Maximum Transmit Unit\s*:\s*(\S+) bytes", ("mtu_bytes",)),
    (r"TTL invalid packet number:\s*(\S+)", ("ttl_invalid_packets",)),
    (r"Policy routing is (.+), using route map (.+)", ("policy_routing", "route_map")),
)


def _property(entry: dict, row: str) -> None:
    if address := _ADDRESS.fullmatch(row):
        details = Address()
        if populated(address[2]):
            details["address_assignment"] = address[2]
        insert(entry.setdefault("internet_addresses", {}), address[1], details, row)
        return
    if traffic := _TRAFFIC.fullmatch(row):
        keys = ("packets", "bytes", "multicasts")
        insert(
            entry, traffic[1], cells(row, keys, traffic.groups()[1:], numbers=keys), row
        )
        return
    for pattern, keys in _PROPERTIES:
        if match := re.fullmatch(pattern, row):
            values = cells(
                row, keys, match.groups(), numbers=("mtu_bytes", "ttl_invalid_packets")
            )
            for key, value in values.items():
                insert(entry, key, value, row)
            return
    raise ValueError(f"Invalid IP interface field: {row}")


def _interface(state: str, rows: list[str]) -> Interface:
    entry: dict = {}
    if populated(state):
        entry["current_state"] = state
    section: dict | None = None
    for row in rows:
        if match := _INPUT.fullmatch(row.strip()):
            section = {}
            if populated(match[2]):
                section["packets"] = number(match[2], row)
            insert(entry, match[1].lower(), section, row)
        elif section is not None and (detail := _DETAIL.fullmatch(row)):
            if populated(detail[2]):
                insert(
                    section.setdefault("counters", {}),
                    detail[1],
                    number(detail[2], row),
                    row,
                )
        else:
            section = None
            _property(entry, row.strip())
    return cast(Interface, entry)


@register(OS.HP_COMWARE, "display ip interface")
class DisplayIpInterfaceParser(
    BaseParser[DisplayIpInterfaceResult, "DisplayIpInterfaceResultWithNulls"]
):
    """Parse 'display ip interface'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayIpInterfaceResult:
        """Parse the output of 'display ip interface'."""
        interfaces: dict[str, Interface] = {}
        for header, rows in blocks(lines(output, aligned=True), _HEADER):
            insert(
                interfaces,
                port(header[1], header[0]),
                _interface(header[2], rows),
                header[0],
            )
        return {"interfaces": interfaces}
