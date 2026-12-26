"""Parse 'show mvr groups' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._routing import (
    MISSING,
    insert,
    interface_name,
    row_fields,
)
from muninn.parsers.nxos._tables import lines
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import GroupAddress, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_mvr_groups import ShowMvrGroupsResultWithNulls


class GroupRange(TypedDict):
    """MVR range with either a count or a mask."""

    group_end: str
    count: NotRequired[int]
    mask: NotRequired[str]
    global_default: NotRequired[bool]
    interface: NotRequired[str]


class ShowMvrGroupsResult(TypedDict):
    """Group ranges by MVR VLAN and start address."""

    vlans: dict[VlanId, dict[GroupAddress, GroupRange]]


_ROW = re.compile(
    rf"({IPV4_ADDRESS}) (?P<group_end>{IPV4_ADDRESS}) "
    rf"(?:(?P<count>\d+)|(?P<mask>/\d+)|{MISSING}) "
    rf"(\*?)(\d+)(?: (?P<interface>{INTERFACE_NAME}|{MISSING}))?"
)


@register(OS.CISCO_NXOS, "show mvr groups")
class ShowMvrGroupsParser(
    BaseParser[ShowMvrGroupsResult, "ShowMvrGroupsResultWithNulls"]
):
    """Parse 'show mvr groups' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMvrGroupsResult:
        """Parse 'show mvr groups' output."""
        columns = {
            "Group start Group end Count MVR-VLAN Interface": (0, 15, 31, 38, 47)
        }
        rows = list(lines(output, columns))
        if rows and rows[0] == "* - Global default MVR VLAN.":
            rows.pop(0)
        if len(rows) < 2 or rows[0] not in columns or rows[1] != "Mask":
            raise ValueError(f"Expected MVR group headings: {rows[:2]}")
        vlans: dict[str, dict[str, GroupRange]] = {}
        for line in rows[2:]:
            if SEPARATOR_DASH_SPACE_RE.fullmatch(line):
                continue
            if not (match := _ROW.fullmatch(line)):
                raise ValueError(f"Invalid MVR group: {line}")
            entry = cast(
                GroupRange, row_fields(match, count=int, interface=interface_name)
            )
            if match[5]:
                entry["global_default"] = True
            insert(vlans.setdefault(match[6], {}), match[1], entry, line)
        if not vlans:
            raise ValueError("Missing MVR groups")
        return {"vlans": vlans}
