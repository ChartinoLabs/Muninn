"""Parse IOS-XE 'show vlan internal usage' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._switching import reported, table_rows
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_vlan_internal_usage import (
        ShowVlanInternalUsageResultWithNulls,
    )


_ROW = re.compile(r"(\d+)(?:\s+(.+))?")


class InternalVlan(TypedDict):
    """Reported use of one internal VLAN."""

    usage: NotRequired[str]


class ShowVlanInternalUsageResult(TypedDict):
    """Parsed 'show vlan internal usage' output."""

    vlans: dict[VlanId, InternalVlan]


@register(OS.CISCO_IOSXE, "show vlan internal usage")
class ShowVlanInternalUsageParser(
    BaseParser[ShowVlanInternalUsageResult, "ShowVlanInternalUsageResultWithNulls"]
):
    """Parse 'show vlan internal usage' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVlanInternalUsageResult:
        """Map internal VLAN IDs to their reported usage."""
        vlans: dict[str, InternalVlan] = {}
        for match in table_rows(output, ("VLAN Usage",), _ROW):
            vlan, usage = match.groups("")
            if vlan in vlans:
                raise ValueError(f"Duplicate internal VLAN: {match[0]}")
            if INTERFACE_NAME_RE.fullmatch(usage):
                usage = canonical_interface_name(usage, os=OS.CISCO_IOSXE)
            entry = InternalVlan()
            if reported(usage):
                entry["usage"] = usage
            vlans[vlan] = entry
        if not vlans:
            raise ValueError("No internal VLAN usage found")
        return {"vlans": vlans}
