"""Parse NX-OS 'show forwarding ipv4' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._tables import blocks, insert, lines
from .show_forwarding_ipv4_route import (
    ForwardingRoute,
    ForwardingVrf,
    TableName,
    forwarding_table,
)

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_forwarding_ipv4 import (
        ShowForwardingIpv4ResultWithNulls,
    )


SlotNumber = Annotated[str, SchemaDoc("Slot number.")]


class Slot(TypedDict, total=False):
    """Named VRFs and tables identified only by a numeric ID."""

    vrfs: dict[VrfName, ForwardingVrf]
    tables: dict[TableName, dict[Prefix, ForwardingRoute]]


class ShowForwardingIpv4Result(TypedDict):
    """IPv4 forwarding by slot."""

    slots: dict[SlotNumber, Slot]


def _slot(rows: list[str]) -> Slot:
    slot = Slot()
    heading = r"IPv4 routes for table (?:(\S+)/(\S+)|(0x[\da-fA-F]+))"
    for header, body in blocks(rows, heading):
        routes = forwarding_table(body)
        if header[1]:
            vrfs = slot.setdefault("vrfs", {})
            tables = vrfs.setdefault(header[1], {"tables": {}})["tables"]
            insert(tables, header[2], routes)
        else:
            insert(slot.setdefault("tables", {}), header[3], routes)
    return slot


@register(OS.CISCO_NXOS, "show forwarding ipv4 recursive")
@register(
    OS.CISCO_NXOS,
    r"show forwarding ipv4(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show forwarding ipv4 [vrf <vrf>]",
)
class ShowForwardingIpv4Parser(
    BaseParser[ShowForwardingIpv4Result, "ShowForwardingIpv4ResultWithNulls"]
):
    """Parse show forwarding ipv4 on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowForwardingIpv4Result:
        """Read the CLI output."""
        slots: dict[str, Slot] = {}
        output = re.sub(r"^\s*#\S+ (?=show forwarding ipv4)", "", output)
        rows = (line for line in lines(output) if not re.fullmatch(r"=+", line))
        for header, body in blocks(rows, r"slot (\d+)"):
            insert(slots, header[1], _slot(body))
        return {"slots": slots}
