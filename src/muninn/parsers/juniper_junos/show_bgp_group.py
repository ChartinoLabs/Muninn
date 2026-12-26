"""Parser for 'show bgp group' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._bgp_tables import (
    RIB,
    GroupName,
    GroupTotals,
    TableEntry,
    path_tables,
    rib_counts,
    split_totals,
)
from muninn.parsers.juniper_junos._route_output import (
    COUNT,
    TableName,
    blocks,
    counters,
    insert_unique,
    output_lines,
    unwrap,
)
from muninn.registry import register
from muninn.schema import NeighborAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_bgp_group import ShowBgpGroupResultWithNulls


class PeerRib(TypedDict, total=False):
    """Per-peer counters, including advertisements in the detail form."""

    active: int
    received: int
    accepted: int
    damped: int
    advertised: int


class PeerEntry(TypedDict):
    """BGP peer with optional port, queue state, and RIBs."""

    peer_address: str
    peer_port: NotRequired[int]
    route_queue_timer: NotRequired[str]
    route_queue: NotRequired[str]
    ribs: NotRequired[dict[TableName, PeerRib]]


class GroupEntry(TypedDict):
    """Group configuration and neighbors."""

    type: str
    peer_as: NotRequired[str]
    local_as: NotRequired[str]
    index: NotRequired[int]
    flags: list[str]
    export_policies: NotRequired[list[str]]
    options: NotRequired[list[str]]
    holdtime: NotRequired[int]
    graceful_shutdown_receiver_local_preference: NotRequired[int]
    total_peers: NotRequired[int]
    established: NotRequired[int]
    neighbors: NotRequired[dict[NeighborAddress, PeerEntry]]


class TablePrefixes(TypedDict):
    """Overall prefix statistics in the detail footer."""

    received_prefixes: NotRequired[int]
    accepted_prefixes: NotRequired[int]
    active_prefixes: NotRequired[int]
    suppressed_due_to_damping: NotRequired[int]
    received_external_prefixes: NotRequired[int]
    active_external_prefixes: NotRequired[int]
    externals_suppressed: NotRequired[int]
    received_internal_prefixes: NotRequired[int]
    active_internal_prefixes: NotRequired[int]
    internals_suppressed: NotRequired[int]
    rib_state: NotRequired[str]


class ShowBgpGroupResult(TypedDict):
    """BGP groups and the optional path or prefix statistics footer."""

    groups: dict[GroupName, GroupEntry]
    totals: GroupTotals
    tables: NotRequired[dict[TableName, TableEntry]]
    prefix_statistics: NotRequired[dict[TableName, TablePrefixes]]


_GROUP = re.compile(r"Group Type:\s+(\S+)(?:\s+AS:\s+(\S+))?\s+Local AS:\s+(\S+)")
_NAME_TAIL = rf"Index:\s+({COUNT})\s+Flags:\s+<([^>]*)>"
_NAME = re.compile(r"Name:\s+(\S+)\s+" + _NAME_TAIL)
_PEER = re.compile(r"([\da-fA-F]*[.:][\da-fA-F.:]+)(?:\+(\d+))?")
_QUEUE = re.compile(r"Route Queue Timer:\s+(.+?)\s+Route Queue:\s+(.+)")
_TABLE = re.compile(r"Table\s+(\S+)")
_PEER_COUNTERS = {
    "Active prefixes": "active",
    "Received prefixes": "received",
    "Accepted prefixes": "accepted",
    "Suppressed due to damping": "damped",
    "Advertised prefixes": "advertised",
}


def _table_fields(rows: list[str], *, peer: bool) -> dict[str, int | str]:
    values: dict[str, int | str] = {}
    for line in rows:
        label, sep, value = line.partition(":")
        value = value.strip()
        key = _PEER_COUNTERS.get(label) if peer else label.lower().replace(" ", "_")
        if (
            not sep
            or not key
            or (not peer and key not in TablePrefixes.__annotations__)
        ):
            raise ValueError(f"Unexpected BGP counter: {line}")
        if not populated(value):
            continue
        if key == "rib_state":
            insert_unique(values, key, value, line)
        elif value.isdecimal():
            insert_unique(values, key, int(value), line)
        else:
            raise ValueError(f"Invalid BGP counter: {line}")
    return values


def _peer(address: re.Match[str], rows: list[str]) -> PeerEntry:
    entry = PeerEntry(peer_address=address[1])
    if address[2]:
        entry["peer_port"] = int(address[2])
    if rows and (queue := _QUEUE.fullmatch(rows[0])):
        rows = rows[1:]
        if populated(queue[1]) and queue[1] != "unset":
            entry["route_queue_timer"] = queue[1]
        if populated(queue[2]):
            entry["route_queue"] = queue[2]
    if rows and _TABLE.fullmatch(rows[0]):
        for table, fields in blocks(rows, _TABLE):
            rib = cast(PeerRib, _table_fields(fields, peer=True))
            insert_unique(entry.setdefault("ribs", {}), table[1], rib, table[0])
    else:
        for line in rows:
            if not (m := RIB.fullmatch(line)):
                raise ValueError(f"Invalid BGP RIB: {line}")
            insert_unique(
                entry.setdefault("ribs", {}),
                m[1],
                PeerRib(**rib_counts(m.groups()[1:])),
                line,
            )
    return entry


def _settings(lines: list[str]) -> dict[str, object]:
    settings: dict[str, object] = {}
    options: list[str] = []
    for line in lines:
        if m := re.fullmatch(r"Export:\s+\[\s*(.*?)\s*\]", line):
            # Parenthesized policies are expressions, including nested operators.
            policies = [m[1]] if m[1].startswith("(") else m[1].split()
            if not m[1] or populated(m[1]):
                insert_unique(settings, "export_policies", policies, line)
        elif m := re.fullmatch(r"Options:\s+<([^>]*)>", line):
            options.extend(m[1].split())
            settings["options"] = options
        elif m := re.fullmatch(
            rf"(Holdtime|Graceful Shutdown Receiver local-preference):\s+({COUNT})",
            line,
        ):
            if populated(m[2]):
                key = m[1].lower().replace(" ", "_").replace("-", "_")
                insert_unique(settings, key, int(m[2]), line)
        elif m := re.fullmatch(
            rf"Total peers:\s+({COUNT})\s+Established:\s+({COUNT})", line
        ):
            for key, count in counters(
                ("total_peers", "established"), m.groups()
            ).items():
                insert_unique(settings, key, count, line)
        else:
            raise ValueError(f"Invalid group setting: {line}")
    return settings


def _groups(lines: list[str]) -> dict[str, GroupEntry]:
    groups: dict[str, GroupEntry] = {}
    for header, rows in blocks(lines, _GROUP):
        rows = list(unwrap(rows, r"Name:\s+\S+", _NAME_TAIL))
        if not rows or not (name := _NAME.fullmatch(rows[0])):
            raise ValueError(f"Missing BGP group name: {rows[:1]}")
        start = next(
            (i for i, line in enumerate(rows) if _PEER.fullmatch(line)), len(rows)
        )
        group = GroupEntry(type=header[1], flags=name[3].split())
        if populated(name[2]):
            group["index"] = int(name[2])
        if populated(header[2]):
            group["peer_as"] = header[2]
        if populated(header[3]):
            group["local_as"] = header[3]
        cast(dict[str, object], group).update(_settings(rows[1:start]))
        for address, details in blocks(rows[start:], _PEER):
            insert_unique(
                group.setdefault("neighbors", {}),
                address[1],
                _peer(address, details),
                address[0],
            )
        insert_unique(groups, name[1], group, name[0])
    return groups


@register(OS.JUNIPER_JUNOS, "show bgp group detail")
@register(OS.JUNIPER_JUNOS, "show bgp group brief")
class ShowBgpGroupParser(BaseParser[ShowBgpGroupResult, "ShowBgpGroupResultWithNulls"]):
    """Parse brief and detailed Junos BGP groups."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpGroupResult:
        """Parse brief and detailed Junos BGP groups."""
        lines, totals, rows = split_totals(output_lines(output))
        result = ShowBgpGroupResult(groups=_groups(lines), totals=totals)
        if rows and _TABLE.fullmatch(rows[0]):
            for table, fields in blocks(rows, _TABLE):
                values = cast(TablePrefixes, _table_fields(fields, peer=False))
                insert_unique(
                    result.setdefault("prefix_statistics", {}),
                    table[1],
                    values,
                    table[0],
                )
        elif rows:
            result["tables"] = path_tables(rows)
        return result
