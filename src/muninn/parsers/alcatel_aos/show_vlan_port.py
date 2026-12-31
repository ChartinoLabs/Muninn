"""Parse Alcatel-Lucent AOS 'show vlan port' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.alcatel_aos._aos_fields import (
    cells,
    columns,
    insert,
    lines,
    port,
    table,
)
from muninn.registry import register
from muninn.schema import InterfaceName, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.alcatel_aos.show_vlan_port import ShowVlanPortResultWithNulls


class VlanPort(TypedDict, total=False):
    """Membership type and forwarding status."""

    type: str
    status: str


class ShowVlanPortResult(TypedDict):
    """Memberships grouped by VLAN and port."""

    vlans: dict[VlanId, dict[InterfaceName, VlanPort]]


@register(OS.ALCATEL_AOS, "show vlan port")
class ShowVlanPortParser(BaseParser[ShowVlanPortResult, "ShowVlanPortResultWithNulls"]):
    """Parse 'show vlan port'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VLAN, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVlanPortResult:
        """Parse the output of 'show vlan port'."""
        _, cuts, rows = table(
            lines(output, cls.command, aligned=True), "vlan port type status"
        )
        result = ShowVlanPortResult(vlans={})
        for row in rows:
            parts = columns(row, cuts)
            if len(parts) != 4 or not parts[0].isdecimal():
                raise ValueError(f"Invalid VLAN membership: {row}")
            vlan, name, *values = parts
            entry = cast(VlanPort, cells(row, ("type", "status"), values))
            insert(result["vlans"].setdefault(vlan, {}), port(name, row), entry, row)
        return result
