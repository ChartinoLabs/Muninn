"""Parse Extreme EXOS 'show vlan description' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated, unwrap_names
from muninn.parsers.extreme_exos._exos_fields import heading, insert, lines, table
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.extreme_exos.show_vlan_description import (
        ShowVlanDescriptionResultWithNulls,
    )


class Vlan(TypedDict):
    """VLAN name and optional description."""

    name: str
    description: NotRequired[str]


class ShowVlanDescriptionResult(TypedDict):
    """VLAN descriptions by VID and the printed total."""

    vlans: dict[VlanId, Vlan]
    total_vlans: int


@register(OS.EXTREME_EXOS, "show vlan description")
class ShowVlanDescriptionParser(
    BaseParser[ShowVlanDescriptionResult, "ShowVlanDescriptionResultWithNulls"]
):
    """Parse 'show vlan description'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VLAN})

    @classmethod
    def parse(cls, output: str) -> ShowVlanDescriptionResult:
        """Parse the output of 'show vlan description'."""
        rows = lines(output)
        if not rows or not re.fullmatch("-+", rows[0]):
            raise ValueError(f"Expected VLAN table: {rows[:1]}")
        data, tail = table(heading(rows[1:], "Name VID Description"), "-+")
        if (
            tail
            and tail[0] == "> Indicates description string truncated past 57 characters"
        ):
            tail = tail[1:]
        if len(tail) != 1 or not (
            total := re.fullmatch(r"Total number of VLAN\(s\)\s*:\s*(\d+)", tail[0])
        ):
            raise ValueError(f"Invalid VLAN total: {tail or data}")
        vlans: dict[str, Vlan] = {}
        for row in unwrap_names(data):
            match = re.fullmatch(r"(\S+)\s+(\d+)(?:\s+(.+))?", row)
            if not match:
                raise ValueError(f"Invalid VLAN: {row}")
            entry = Vlan(name=match[1])
            if populated(match[3]):
                entry["description"] = match[3]
            insert(vlans, match[2], entry, row)
        return {"vlans": vlans, "total_vlans": int(total[1])}
