"""Parse Huawei VRP 'display vlan' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vlan_ports import Ports, memberships
from muninn.parsers.huawei_vrp._vrp_fields import blocks, columns, count, insert, lines
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_vlan import DisplayVlanResultWithNulls


class Vlan(TypedDict, total=False):
    """Membership and forwarding settings from the VLAN tables."""

    type: str
    ports: Ports
    status: str
    property: str
    mac_learning: str
    statistics: str
    broadcast: str
    multicast: str
    unicast: str
    description: str


class DisplayVlanResult(TypedDict):
    """VLAN reports joined by VID."""

    vlans: dict[VlanId, Vlan]
    total: NotRequired[int]


_FORWARD = ("broadcast", "multicast", "unicast")
_TABLES = {
    "VID Status Property MAC-LRN Statistics Description": (
        "status",
        "property",
        "mac_learning",
        "statistics",
        "description",
    ),
    "VID Type Status Property MAC-LRN STAT BC MC UC Description": (
        "type",
        "status",
        "property",
        "mac_learning",
        "statistics",
        *_FORWARD,
        "description",
    ),
    "VLAN ID Type Status MAC Learning Broadcast/Multicast/Unicast Property": (
        "type",
        "status",
        "mac_learning",
        *_FORWARD,
        "property",
    ),
}
_PORT_TABLES = ("VID Type Ports", "VID Ports")


def _port_table(vlans: dict[str, Vlan], heading: str, rows: list[str]) -> None:
    header = re.compile(
        r"(\d+)(?:\s+(?!\w+:)(\S+))?(?:\s+(.+))?"
        if heading == "VID Type Ports"
        else r"(\d+)(?:\s+(.+))?"
    )
    for match, data in blocks(rows, header):
        vid, *kind, first = match.groups()
        entry = Vlan()
        if kind and populated(kind[0]):
            entry["type"] = kind[0]
        if populated(first) or data:
            entry["ports"] = memberships([first, *data] if populated(first) else data)
        insert(vlans, vid, entry, match[0])


def _settings(vlans: dict[str, Vlan], keys: tuple[str, ...], rows: list[str]) -> None:
    seen: set[str] = set()
    heading = (
        rows[0]
        .replace("VLAN ID", "VLAN_ID")
        .replace("MAC Learning", "MAC_Learning")
        .replace("/", " ")
    )
    starts = [m.start() for m in re.finditer(r"\S+", heading)][1:]
    for row in rows[1:]:
        vid, *values = columns(row, heading)
        # An overlong state can push the remaining columns to the right.
        if any(row[i - 1 : i].strip() for i in starts) or any(
            " " in v for v in values[:-1]
        ):
            vid, *values = row.split(None, len(keys))
            if len(values) == len(keys) - 1 and keys[-1] == "description":
                values.append("")
        if not vid.isdecimal() or vid in seen or len(values) != len(keys):
            raise ValueError(f"Invalid or duplicate VLAN row: {row}")
        seen.add(vid)
        entry = vlans.setdefault(vid, {})
        for key, value in zip(keys, values, strict=True):
            if populated(value):
                insert(cast(dict, entry), key, value, row)


def _preamble(rows: list[str], result: DisplayVlanResult) -> None:
    while rows:
        line = rows[0].strip()
        if match := re.fullmatch(
            r"The total number of VLANs is\s*:\s*(\S+)", line, re.I
        ):
            if (number := count(match[1], line)) is not None:
                insert(cast(dict, result), "total", number, line)
        elif not re.match(r"(?:U|MP|#|\*|MAC-LRN|BC|FWD)\s*:", line):
            return
        rows.pop(0)


@register(OS.HUAWEI_VRP, "display vlan")
class DisplayVlanParser(BaseParser[DisplayVlanResult, "DisplayVlanResultWithNulls"]):
    """Parse 'display vlan'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VLAN, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayVlanResult:
        """Parse the output of 'display vlan'."""
        rows = lines(output, aligned=True)
        result = DisplayVlanResult(vlans={})
        _preamble(rows, result)
        if rows and (heading := " ".join(rows[0].split())) in _PORT_TABLES:
            end = next(
                (
                    i
                    for i, row in enumerate(rows[1:], 1)
                    if " ".join(row.split()) in _TABLES
                ),
                len(rows),
            )
            _port_table(result["vlans"], heading, [row.strip() for row in rows[1:end]])
            del rows[:end]
        if rows:
            keys = _TABLES.get(" ".join(rows[0].split()))
            if not keys:
                raise ValueError(f"Unexpected VLAN heading: {rows[0]}")
            _settings(result["vlans"], keys, rows)
        if not result["vlans"] and result.get("total") != 0:
            raise ValueError("Missing VLAN rows")
        return result
