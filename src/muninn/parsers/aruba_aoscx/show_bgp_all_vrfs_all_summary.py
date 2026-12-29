"""Parse Aruba AOS-CX 'show bgp all-vrfs all summary' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.aruba_aoscx._aoscx_fields import (
    blocks,
    boolean,
    cells,
    columns,
    field_rows,
    insert,
    lines,
    number,
    split_at,
    table,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AddressFamily, NeighborAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_aoscx.show_bgp_all_vrfs_all_summary import (
        ShowBgpAllVrfsAllSummaryResultWithNulls,
    )


class Neighbor(TypedDict, total=False):
    """A peer's state and message counters in this address family."""

    remote_as: str
    messages_received: int
    messages_sent: int
    up_down_time: str
    state: str
    admin_status: str


class Family(TypedDict):
    """Neighbor table for one reported address family."""

    neighbors: dict[NeighborAddress, Neighbor]


class Summary(TypedDict, total=False):
    """BGP settings and address families for a VRF."""

    local_as: str
    router_id: str
    peers: int
    log_neighbor_changes: bool
    configured_hold_time: int
    configured_keep_alive: int
    address_families: dict[AddressFamily, Family]


class ShowBgpAllVrfsAllSummaryResult(TypedDict):
    """BGP summaries by VRF."""

    vrfs: dict[VrfName, Summary]


_VRF = re.compile(r"VRF\s*:\s*(\S+)")
_FAMILY = re.compile(r"Address-family\s*:\s*(.+)")
_HEADER = "Neighbor Remote-AS MsgRcvd MsgSent Up/Down Time State AdminStatus"
_LABELS = {
    "Local AS": "local_as",
    "BGP Router Identifier": "router_id",
    "Peers": "peers",
    "Log Neighbor Changes": "log_neighbor_changes",
    "Cfg. Hold Time": "configured_hold_time",
    "Cfg. Keep Alive": "configured_keep_alive",
}
_SECOND = re.compile(
    r"\s+(?=(?:BGP Router Identifier|Log Neighbor Changes|Cfg\. Keep Alive)\s*:)"
)
_PEER = re.compile(r"(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S.*?)\s+(\S+)")


def _peer(row: str, heading: str) -> list[str]:
    # Unwrapping a long address moves all the remaining columns together.
    width = heading.index("Remote-AS")
    extra = len(row.split(maxsplit=1)[0]) + 1 - width
    if extra > 0:
        heading = heading[:width] + " " * extra + heading[width:]
    match = _PEER.fullmatch(row)
    if match:
        state = heading.index("State")
        # A blank counter can make the first word of a state look like a timer.
        missing_value = any(match.start(i) == state for i in range(2, 6))
        missing_admin = match.start(6) == state and match.start(7) < heading.index(
            "AdminStatus"
        )
        if not missing_value and not missing_admin:
            return list(match.groups())
    parts = columns(row, heading.replace("Up/Down Time", "Up/Down_Time"))
    if not any(parts[1:]) or any(len(value.split()) > 1 for value in parts[1:5]):
        raise ValueError(f"Invalid BGP neighbor: {row}")
    return parts


def _family(rows: list[str]) -> Family:
    family = Family(neighbors={})
    if not rows:
        return family
    keys = (
        "remote_as",
        "messages_received",
        "messages_sent",
        "up_down_time",
        "state",
        "admin_status",
    )
    for row in table(rows, _HEADER):
        address, *values = _peer(row, rows[0])
        if not re.fullmatch(rf"{IPV4_ADDRESS}|[a-fA-F0-9]*:[\da-fA-F:.]+", address):
            raise ValueError(f"Invalid BGP neighbor: {row}")
        data = cells(
            row,
            keys,
            values,
            numbers=("messages_received", "messages_sent"),
        )
        insert(family["neighbors"], address, cast(Neighbor, data), row)
    return family


def _summary(rows: list[str]) -> Summary:
    if not rows or rows[0] != "BGP Summary":
        raise ValueError(f"Missing BGP summary: {rows[:1]}")
    summary, family_rows = split_at(rows[1:], _FAMILY)
    parts = (part for row in summary for part in _SECOND.split(row))
    data: dict[str, object] = {}
    for key, value, row in field_rows(parts, _LABELS):
        if key == "log_neighbor_changes":
            data[key] = boolean(value, row)
        elif key in ("local_as", "router_id"):
            data[key] = value
        else:
            data[key] = number(value, row)
    if family_rows:
        families: dict[str, Family] = {}
        for match, group in blocks(family_rows, _FAMILY):
            insert(families, match[1], _family(group), match[0])
        data["address_families"] = families
    if not data:
        raise ValueError("Missing BGP data")
    return cast(Summary, data)


@register(OS.ARUBA_AOSCX, "show bgp all-vrfs all summary")
class ShowBgpAllVrfsAllSummaryParser(
    BaseParser[
        ShowBgpAllVrfsAllSummaryResult, "ShowBgpAllVrfsAllSummaryResultWithNulls"
    ]
):
    """Parse 'show bgp all-vrfs all summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.BGP, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowBgpAllVrfsAllSummaryResult:
        """Read the settings and address families in each BGP summary."""
        result = ShowBgpAllVrfsAllSummaryResult(vrfs={})
        for match, group in blocks(lines(output, cls.command, unwrap=True), _VRF):
            insert(result["vrfs"], match[1], _summary(group), match[0])
        return result
