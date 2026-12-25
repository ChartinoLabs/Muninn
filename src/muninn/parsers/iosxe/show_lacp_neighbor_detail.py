"""Parse IOS-XE 'show lacp neighbor detail' output."""

import re
from collections.abc import Callable
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks
from muninn.parsers.iosxe._lag import (
    ChannelGroup,
    cells,
    columns,
    interface,
    lag_lines,
    present,
    seconds,
)
from muninn.patterns import INTERFACE_NAME_RE, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import LocalInterface
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lacp_neighbor_detail import (
        ShowLacpNeighborDetailResultWithNulls,
    )


class PortStateFlags(TypedDict, total=False):
    """Partner port state as decoded by the CLI."""

    activity: str
    timeout: str
    aggregation: str
    synchronization: str
    collecting: str
    distributing: str
    defaulted: str
    expired: str


class LacpPartner(TypedDict, total=False):
    """Partner system and port identifiers, keys, and state."""

    system_id: str
    port_number: str
    age_seconds: int | str
    flags: str
    priority: int
    oper_key: str
    port_state: str
    port_state_flags: PortStateFlags


class CpuLoad(TypedDict, total=False):
    """Reported CPU percentages, excluding unavailable readings."""

    five_seconds_percent: int
    five_seconds_interrupt_percent: int
    one_minute_percent: int
    five_minutes_percent: int


class ShowLacpNeighborDetailResult(TypedDict):
    """LACP partners by channel group and local interface."""

    channel_groups: dict[ChannelGroup, dict[LocalInterface, LacpPartner]]
    load: NotRequired[CpuLoad]
    time_source: NotRequired[str]
    time: NotRequired[str]


_TABLES: dict[str, dict[str, Callable[[str], object]]] = {
    "Port System ID Port Number Age Flags": {
        "system_id": str,
        "port_number": str,
        "age_seconds": seconds,
        "flags": str,
    },
    "Port Priority Oper Key Port State": {
        "priority": int,
        "oper_key": str,
        "port_state": str,
    },
    "Activity: Timeout: Aggregation: Synchronization:": {
        "activity": str,
        "timeout": str,
        "aggregation": str,
        "synchronization": str,
    },
    "Collecting: Distributing: Defaulted: Expired:": {
        "collecting": str,
        "distributing": str,
        "defaulted": str,
        "expired": str,
    },
}
_HEADERS = {
    "Partner's information:",
    "Partner Partner Partner",
    "LACP Partner Partner Partner",
    "Port State Flags Decode:",
}


def _read_header(rows: list[str]) -> ShowLacpNeighborDetailResult:
    result = ShowLacpNeighborDetailResult(channel_groups={})
    if rows and rows[0].startswith("Load for "):
        match = re.fullmatch(
            r"Load for five secs:\s*(.+?)%/(.+?)%;\s*one minute:\s*(.+?)%;"
            r"\s*five minutes:\s*(.+?)%",
            rows[0],
        )
        if not match:
            raise ValueError(f"Invalid CPU load: {rows[0]}")
        load = columns(
            rows.pop(0),
            list(match.groups()),
            {
                "five_seconds_percent": int,
                "five_seconds_interrupt_percent": int,
                "one_minute_percent": int,
                "five_minutes_percent": int,
            },
        )
        if load:
            result["load"] = cast(CpuLoad, load)
    if rows and (clock := re.fullmatch(r"Time source is (.+?), (.+)", rows[0])):
        if present(clock[1]):
            result["time_source"] = clock[1]
        if present(clock[2]):
            result["time"] = clock[2]
        rows.pop(0)
    return result


def _read_group(rows: list[str]) -> dict[str, LacpPartner]:
    ports: dict[str, LacpPartner] = {}
    partner = None
    seen: set[str] = set()
    lines = iter(rows)
    for line in lines:
        header = " ".join(line.split())
        if header in _HEADERS:
            continue
        fields = _TABLES.get(header)
        if not fields:
            raise ValueError(f"Unexpected LACP row: {line}")
        row = next(lines, "")
        parts = cells(row, line)
        if "system_id" in fields:
            if not INTERFACE_NAME_RE.fullmatch(parts[0]) or (
                present(parts[1]) and not re.fullmatch(rf"\d+,{MAC_ADDRESS}", parts[1])
            ):
                raise ValueError(f"Invalid LACP partner: {row or line}")
            partner = LacpPartner()
            seen.clear()
            add(ports, interface(parts.pop(0)), partner, row)
        if partner is None:
            raise ValueError(f"Missing LACP partner for: {row}")
        target = (
            partner
            if not header.endswith(":")
            else partner.setdefault("port_state_flags", {})
        )
        if header in seen:
            raise ValueError(f"Duplicate partner fields: {row}")
        seen.add(header)
        cast(dict[str, object], target).update(columns(row, parts, fields))
    if not ports:
        raise ValueError("Missing LACP partners")
    return ports


@register(OS.CISCO_IOSXE, "show lacp neighbor detail")
class ShowLacpNeighborDetailParser(
    BaseParser[ShowLacpNeighborDetailResult, "ShowLacpNeighborDetailResultWithNulls"]
):
    """Parse 'show lacp neighbor detail'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LAG})

    @classmethod
    def parse(cls, output: str) -> ShowLacpNeighborDetailResult:
        """Read optional load and time information, then each partner table."""
        rows = lag_lines(output, aligned=True)
        result = _read_header(rows)
        groups = result["channel_groups"]
        for header, body in blocks(rows, r"Channel group (\d+) neighbors"):
            add(groups, header[1], _read_group(body), header[0])
        if not groups:
            raise ValueError("Missing channel group")
        return result
