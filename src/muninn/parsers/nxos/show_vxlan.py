"""Parse 'show vxlan' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

from ._fabric import insert, reported, table_rows

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_vxlan import ShowVxlanResultWithNulls


class VlanSegmentEntry(TypedDict):
    """VLAN and its reported VN-segment mapping."""

    vlan_id: str
    vn_segment_id: NotRequired[int]


class ShowVxlanResult(TypedDict):
    """VXLAN mappings by VLAN ID."""

    vlans: dict[VlanId, VlanSegmentEntry]


@register(OS.CISCO_NXOS, "show vxlan")
class ShowVxlanParser(BaseParser[ShowVxlanResult, "ShowVxlanResultWithNulls"]):
    """Parse the VN-Segment table independently of the legacy Segment-id layout."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.VLAN, ParserTag.VXLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVxlanResult:
        """Reject malformed and duplicate mappings under the VXLAN heading."""
        vlans: dict[str, VlanSegmentEntry] = {}
        for line in table_rows(output, "Vlan VN-Segment"):
            match = re.fullmatch(r"\s*(\d+)(?:\s+(.+))?", line)
            if not match:
                raise ValueError(f"Invalid VLAN mapping: {line}")
            vlan, segment = match.groups()
            entry = VlanSegmentEntry(vlan_id=vlan)
            if segment and reported(segment):
                if not segment.isdecimal():
                    raise ValueError(f"Invalid VLAN mapping: {line}")
                entry["vn_segment_id"] = int(segment)
            insert(vlans, vlan, entry, line)
        if not vlans:
            raise ValueError("No VLAN segment mappings found")
        return ShowVxlanResult(vlans=vlans)
