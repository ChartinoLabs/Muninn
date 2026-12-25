"""Parse IOS-XE 'show vlan filter' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._switching import reported, vlan_lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_vlan_filter import ShowVlanFilterResultWithNulls


VlanMapName = Annotated[str, SchemaDoc("VLAN map name.")]
_MAP = re.compile(r"VLAN Map (\S+) is filtering VLANs:")
_VLANS = re.compile(r"\d+(?:-\d+)?(?:,\s*\d+(?:-\d+)?)*")


class ShowVlanFilterResult(TypedDict):
    """Parsed 'show vlan filter' output."""

    vlan_maps: dict[VlanMapName, list[str]]


@register(OS.CISCO_IOSXE, "show vlan filter")
class ShowVlanFilterParser(
    BaseParser[ShowVlanFilterResult, "ShowVlanFilterResultWithNulls"]
):
    """Parse 'show vlan filter' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.VLAN, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVlanFilterResult:
        """Keep VLAN ranges in the order printed for each filter."""
        maps: dict[str, list[str]] = {}
        current: list[str] | None = None
        for line in vlan_lines(output):
            if match := _MAP.fullmatch(line):
                if match[1] in maps or current == []:
                    raise ValueError(f"Invalid or repeated VLAN map: {line}")
                current = []
                maps[match[1]] = current
            elif current is not None and not reported(line):
                current = None
            elif current is not None and _VLANS.fullmatch(line):
                current.extend(item.strip() for item in line.split(","))
            else:
                raise ValueError(f"Invalid VLAN filter row: {line}")
        if not maps or current == []:
            raise ValueError("Missing VLAN filter entries")
        return {"vlan_maps": maps}
