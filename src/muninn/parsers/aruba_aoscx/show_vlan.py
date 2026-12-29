"""Parse Aruba AOS-CX 'show vlan' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.aruba_aoscx._aoscx_fields import (
    cells,
    columns,
    insert,
    interface,
    lines,
    table,
)
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_aoscx.show_vlan import ShowVlanResultWithNulls


class Vlan(TypedDict, total=False):
    """VLAN details with member ranges as printed."""

    name: str
    status: str
    reason: str
    type: str
    interfaces: list[str]


class ShowVlanResult(TypedDict):
    """VLANs keyed by ID."""

    vlans: dict[VlanId, Vlan]


_HEADER = "VLAN Name Status Reason Type Interfaces"
_PORT = r"(?:\d+/\d+/\d+|[A-Za-z]+\d+)"
_RANGE = re.compile(rf"{_PORT}(?:-{_PORT})?")


def _members(text: str, row: str) -> list[str]:
    members = text.split(",")
    if not all(_RANGE.fullmatch(item) for item in members):
        raise ValueError(f"Invalid VLAN membership: {row}")
    return [interface(item) for item in members]


def _rows(rows: list[str]) -> list[str]:
    joined: list[str] = []
    for row in rows:
        if joined and joined[-1].endswith(","):
            joined[-1] += row
        else:
            joined.append(row)
    return joined


@register(OS.ARUBA_AOSCX, "show vlan")
class ShowVlanParser(BaseParser[ShowVlanResult, "ShowVlanResultWithNulls"]):
    """Parse 'show vlan'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VLAN, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVlanResult:
        """Read VLANs and join wrapped membership ranges."""
        result = ShowVlanResult(vlans={})
        rows = lines(output, cls.command)
        for row in _rows(table(rows, _HEADER)):
            parts = re.split(r"\s{2,}", row)
            # Use the printed positions when aligned. A long value can push
            # subsequent columns to the right, leaving only spacing as a guide.
            if (
                len(parts) != 6
                or len(row) - len(parts[-1]) == rows[0].index("Interfaces")
                or not _RANGE.fullmatch(parts[-1].split(",")[0])
            ):
                parts = columns(row, rows[0], full=True)
            if not parts[0].isdecimal() or not any(parts[1:]):
                raise ValueError(f"Invalid VLAN row: {row}")
            entry = cast(
                Vlan, cells(row, ("name", "status", "reason", "type"), parts[1:5])
            )
            if populated(parts[5]):
                entry["interfaces"] = _members(parts[5], row)
            insert(result["vlans"], parts[0], entry, row)
        return result
