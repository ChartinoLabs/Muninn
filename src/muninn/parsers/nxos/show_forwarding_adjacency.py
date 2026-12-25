"""Parse NX-OS 'show forwarding adjacency' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._tables import blocks, insert, lines, wrapped

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_forwarding_adjacency import (
        ShowForwardingAdjacencyResultWithNulls,
    )


Slot = Annotated[str, SchemaDoc("Slot number.")]
NextHop = Annotated[str, SchemaDoc("IPv4 next hop.")]


class ForwardingTable(TypedDict):
    """Rewrite information by next hop and interface."""

    address_families: NotRequired[
        dict[AddressFamily, dict[NextHop, dict[InterfaceName, str]]]
    ]


class ShowForwardingAdjacencyResult(ForwardingTable):
    """Global or per-slot adjacency tables."""

    slots: NotRequired[dict[Slot, ForwardingTable]]


def _table(rows: list[str]) -> ForwardingTable:
    result = ForwardingTable()
    if not rows:
        return result
    for header, body in blocks(rows, r"(\S+) adjacency information"):
        table: dict[str, dict[str, str]] = {}
        insert(result.setdefault("address_families", {}), header[1], table)
        pattern = rf"({IPV4_ADDRESS}) ({MAC_ADDRESS}) ({INTERFACE_NAME})"
        for line in wrapped(body, pattern):
            if line in {
                "next-hop rewrite info interface",
                "next-hop rewrite info interface Origin AS Peer AS Neighbor",
            } or re.fullmatch("[- ]+", line):
                continue
            if not (m := re.fullmatch(pattern, line)):
                raise ValueError(f"Invalid forwarding adjacency: {line}")
            interface = canonical_interface_name(m[3], os=OS.CISCO_NXOS)
            insert(table.setdefault(m[1], {}), interface, m[2])
    return result


@register(OS.CISCO_NXOS, "show forwarding adjacency")
class ShowForwardingAdjacencyParser(
    BaseParser[ShowForwardingAdjacencyResult, "ShowForwardingAdjacencyResultWithNulls"]
):
    """Parse show forwarding adjacency on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowForwardingAdjacencyResult:
        """Parse the CLI output."""
        rows = [r for r in lines(output) if r != "======="]
        if not rows:
            raise ValueError("No forwarding adjacency information")
        if not rows[0].startswith("slot "):
            return ShowForwardingAdjacencyResult(**_table(rows))
        slots: dict[str, ForwardingTable] = {}
        for header, body in blocks(rows, r"slot (\d+)"):
            insert(slots, header[1], _table(body))
        return {"slots": slots}
