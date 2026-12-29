"""Parse HP Comware 'display vlan brief' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_comware._comware_fields import insert, lines, number, port, table
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_comware.display_vlan_brief import (
        DisplayVlanBriefResultWithNulls,
    )


class VlanBrief(TypedDict, total=False):
    """VLAN name and reported ports."""

    name: str
    ports: list[str]


class DisplayVlanBriefResult(TypedDict):
    """Supported range, default VLAN, and membership."""

    supported_minimum_vlan_id: NotRequired[int]
    supported_maximum_vlan_id: NotRequired[int]
    default_vlan_id: NotRequired[int]
    vlans: dict[VlanId, VlanBrief]


_RANGE = re.compile(r"(Supported Minimum|Supported Maximum|Default) VLAN ID:\s*(\S+)")


def _summary(result: DisplayVlanBriefResult, rows: list[str]) -> None:
    if rows[0].strip() == "Brief information about all VLANs:":
        rows.pop(0)
    while rows and (match := _RANGE.fullmatch(rows[0].strip())):
        row = rows.pop(0)
        key = match[1].lower().replace(" ", "_") + "_vlan_id"
        if populated(match[2]):
            insert(cast(dict, result), key, number(match[2], row), row)


@register(OS.HP_COMWARE, "display vlan brief")
class DisplayVlanBriefParser(
    BaseParser[DisplayVlanBriefResult, "DisplayVlanBriefResultWithNulls"]
):
    """Parse 'display vlan brief'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VLAN, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayVlanBriefResult:
        """Parse the output of 'display vlan brief'."""
        rows = lines(output, aligned=True)
        result = DisplayVlanBriefResult(vlans={})
        _summary(result, rows)
        entry = None
        data = table(rows, "VLAN ID Name Port")
        start = rows[0].index("Port")
        for row in data:
            first, ports = row[:start].strip(), row[start:].strip()
            if first:
                match = re.fullmatch(r"(\d+)(?:\s+(.+))?", first)
                if not match:
                    raise ValueError(f"Invalid VLAN: {row}")
                entry = VlanBrief()
                if populated(match[2]):
                    entry["name"] = match[2]
                insert(result["vlans"], match[1], entry, row)
            if entry is None:
                raise ValueError(f"Orphan VLAN ports: {row}")
            if populated(ports):
                entry.setdefault("ports", []).extend(
                    port(name, row) for name in ports.split()
                )
        return result
