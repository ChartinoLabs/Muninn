"""Parse HP ProCurve 'show vlan' and 'show vlans' output."""

from typing import TYPE_CHECKING, ClassVar, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_procurve._procurve_fields import (
    fields,
    insert,
    lines,
    split_at,
    table,
    yes_no,
)
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_procurve.show_vlans import ShowVlansResultWithNulls


class Vlan(TypedDict, total=False):
    """VLAN name, state, and flags."""

    name: str
    status: Required[str]
    voice: bool
    jumbo: bool


class ShowVlansResult(TypedDict, total=False):
    """VLAN limits, assignments, and per-VLAN state."""

    maximum_vlans: int
    primary_vlan: str
    management_vlan: str
    vlans: Required[dict[VlanId, Vlan]]


_LABELS = {
    "Maximum VLANs to support": "maximum_vlans",
    "Primary VLAN": "primary_vlan",
    "Management VLAN": "management_vlan",
}
_HEADINGS = (
    "802.1Q VLAN ID Name Status Voice Jumbo",
    "802.1Q VLAN ID Name Status Voice",
    "VLAN ID Name | Status Voice Jumbo",
    "VLAN ID Name Status Voice",
)


@register(OS.HP_PROCURVE, "show vlan")
@register(OS.HP_PROCURVE, "show vlans")
class ShowVlansParser(BaseParser[ShowVlansResult, "ShowVlansResultWithNulls"]):
    """Parse 'show vlan' and 'show vlans'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVlansResult:
        """Read the VLAN information table under either spelling."""
        first = output.lstrip().partition("\n")[0].rstrip()
        command = "show vlan" if first.endswith("show vlan") else "show vlans"
        rows = lines(output, command, "Status and Counters - VLAN Information")
        settings, data = split_at(rows, r"(?:802\.1Q\s+)?VLAN ID\s+Name.*")
        result = cast(
            ShowVlansResult, fields(settings, _LABELS, numbers=("maximum_vlans",))
        )
        result["vlans"] = {}
        for row, cells in table(data, *_HEADINGS):
            vlan, name, status, voice, *jumbo = cells
            if not vlan.isdecimal() or not populated(status):
                raise ValueError(f"Invalid VLAN: {row}")
            entry = Vlan(status=status)
            if populated(name):
                entry["name"] = name
            if populated(voice):
                entry["voice"] = yes_no(voice, row)
            if jumbo and populated(jumbo[0]):
                entry["jumbo"] = yes_no(jumbo[0], row)
            insert(result["vlans"], vlan, entry, row)
        return result
