"""Parse show vlan group on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_vlan_group import ShowVlanGroupResultWithNulls

GroupName = Annotated[str, SchemaDoc("VLAN group name.")]


class ShowVlanGroupResult(TypedDict):
    """VLAN identifiers and ranges by group."""

    groups: dict[GroupName, list[str]]


@register(OS.CISCO_IOS, "show vlan group")
@register(OS.CISCO_IOSXE, "show vlan group")
class ShowVlanGroupParser(
    BaseParser[ShowVlanGroupResult, "ShowVlanGroupResultWithNulls"]
):
    """Parse show vlan group on IOS and IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VLAN})

    @classmethod
    def parse(cls, output: str) -> ShowVlanGroupResult:
        """Keep individual VLANs and ranges in printed order."""
        lines = Lines(output, cls.command)
        groups: dict[str, list[str]] = {}
        while lines.rows:
            row = lines.expect(
                r"vlan group (\S+)\s*:\s*(\d+(?:-\d+)?(?:,\s*\d+(?:-\d+)?)*)"
            )
            add(groups, row[1], re.split(r",\s*", row[2]), row[0])
        return {"groups": groups}
