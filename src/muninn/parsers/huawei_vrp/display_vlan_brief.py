"""Parse Huawei VRP 'display vlan brief' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vlan_ports import Ports, memberships
from muninn.parsers.huawei_vrp._vrp_fields import blocks, columns, insert, lines
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_vlan_brief import (
        DisplayVlanBriefResultWithNulls,
    )


class VlanBrief(TypedDict, total=False):
    """VLAN name, status and groupings of ports."""

    name: str
    status: str
    ports: Ports


class DisplayVlanBriefResult(TypedDict):
    """VLAN summary by VID."""

    vlans: dict[VlanId, VlanBrief]


@register(OS.HUAWEI_VRP, "display vlan brief")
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
        rows = lines(output)
        if rows[0] == "U:Up;D:Down;TG:Tagged;UT:Untagged;":
            rows.pop(0)
        if len(rows) < 2 or " ".join(rows[0].split()) != "VID Name Status Ports":
            raise ValueError(f"Invalid VLAN heading: {rows[:2]}")
        result = DisplayVlanBriefResult(vlans={})
        for match, data in blocks(rows[1:], re.compile(r"(\d+)\s+.+")):
            vid, name, status, ports = columns(match[0], rows[0])
            if ports and not re.match(r"\w+:", ports) and populated(ports):
                wide = re.fullmatch(r"\d+\s+(.+?\s+)?(\S+)\s+(\w+:.*)", match[0])
                if not wide:
                    raise ValueError(f"Invalid VLAN row: {match[0]}")
                name, status, ports = (wide[1] or "").strip(), wide[2], wide[3]
            entry = VlanBrief()
            if populated(name):
                entry["name"] = name
            if populated(status):
                entry["status"] = status
            if populated(ports) or data:
                entry["ports"] = memberships(
                    [ports, *data] if populated(ports) else data
                )
            if not entry or not vid.isdecimal() or " " in status:
                raise ValueError(f"Invalid VLAN row: {match[0]}")
            insert(result["vlans"], vid, entry, match[0])
        return result
