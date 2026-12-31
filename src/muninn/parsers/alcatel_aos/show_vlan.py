"""Parse Alcatel-Lucent AOS 'show vlan' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.alcatel_aos._aos_fields import (
    cells,
    columns,
    insert,
    lines,
    named_rows,
    table,
)
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.alcatel_aos.show_vlan import ShowVlanResultWithNulls


class Vlan(TypedDict, total=False):
    """VLAN status, forwarding settings, and name."""

    type: str
    admin: str
    oper: str
    stree_1x1: str
    stree_flat: str
    auth: str
    ip: str
    mble_tag: str
    src_lrn: str
    mtu: int
    name: str


class ShowVlanResult(TypedDict):
    """VLAN properties by VLAN ID."""

    vlans: dict[VlanId, Vlan]


_COLUMNS = {
    "stree mble src vlan type admin oper 1x1 flat auth ip tag lrn name": (
        "type",
        "admin",
        "oper",
        "stree_1x1",
        "stree_flat",
        "auth",
        "ip",
        "mble_tag",
        "src_lrn",
        "name",
    ),
    "vlan type admin oper ip mtu name": ("type", "admin", "oper", "ip", "mtu", "name"),
}


@register(OS.ALCATEL_AOS, "show vlan")
class ShowVlanParser(BaseParser[ShowVlanResult, "ShowVlanResultWithNulls"]):
    """Parse 'show vlan'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VLAN, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVlanResult:
        """Parse the output of 'show vlan'."""
        heading, cuts, rows = table(lines(output, cls.command, aligned=True), *_COLUMNS)
        keys = _COLUMNS[heading]
        result = ShowVlanResult(vlans={})
        for row in named_rows(rows, cuts):
            vlan, *values = columns(row, cuts, name=True)
            if not vlan.isdecimal():
                raise ValueError(f"Invalid VLAN: {row}")
            entry = cast(Vlan, cells(row, keys, values, numbers=("mtu",)))
            insert(result["vlans"], vlan, entry, row)
        return result
