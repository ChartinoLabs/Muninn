"""Parse 'ipv6 neighbor print' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress
from muninn.tags import ParserTag

from ._print_rows import add, entry, identifier, interface_name, print_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.ipv6_neighbor_print import (
        Ipv6NeighborPrintResultWithNulls,
    )


class Neighbor(TypedDict):
    """Link-layer address and reachability on one interface."""

    flags: NotRequired[list[str]]
    mac_address: NotRequired[str]
    status: str


class Ipv6NeighborPrintResult(TypedDict):
    """IPv6 neighbors by interface and address."""

    interfaces: dict[InterfaceName, dict[NeighborAddress, Neighbor]]


@register(OS.MIKROTIK_ROUTEROS, "ipv6 neighbor print without-paging")
@register(OS.MIKROTIK_ROUTEROS, "ipv6 neighbor print")
class Ipv6NeighborPrintParser(
    BaseParser[Ipv6NeighborPrintResult, "Ipv6NeighborPrintResultWithNulls"]
):
    """Read IPv6 neighbors by interface and address."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> Ipv6NeighborPrintResult:
        """Parse 'ipv6 neighbor print' output."""
        interfaces: dict[str, dict[str, Neighbor]] = {}
        for line, fields in print_rows(output):
            name = interface_name(identifier(fields, "interface", line))
            address = identifier(fields, "address", line)
            add(
                interfaces.setdefault(name, {}),
                address,
                entry(Neighbor, fields, line),
                line,
            )
        if not interfaces:
            raise ValueError("No IPv6 neighbors found")
        return {"interfaces": interfaces}
