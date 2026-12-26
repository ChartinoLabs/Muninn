"""Parse IOS-XE 'show vlan remote-span' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_vlan_remote_span import (
        ShowVlanRemoteSpanResultWithNulls,
    )


class ShowVlanRemoteSpanResult(TypedDict):
    """Remote SPAN VLAN IDs in CLI order."""

    remote_span_vlans: list[VlanId]


@register(OS.CISCO_IOSXE, "show vlan remote-span")
class ShowVlanRemoteSpanParser(
    BaseParser[ShowVlanRemoteSpanResult, "ShowVlanRemoteSpanResultWithNulls"]
):
    """Parse show vlan remote-span."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VLAN, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVlanRemoteSpanResult:
        """Read the CLI output."""
        body = re.sub(r",[ \t]*\r?\n[ \t]*(?=\d)", ",", output)
        rows = Lines(body, cls.command)
        rows.expect("Remote SPAN VLANs")
        rows.expect(SEPARATOR_DASH)
        vlans: list[str] = []
        while rows.rows:
            row = rows.expect(r"\d+(?:,\s*\d+)*")[0]
            for vlan in re.split(r",\s*", row):
                if vlan in vlans:
                    raise ValueError(f"Duplicate remote SPAN VLAN: {row}")
                vlans.append(vlan)
        if not vlans:
            raise ValueError("Missing remote SPAN VLANs")
        return {"remote_span_vlans": vlans}
