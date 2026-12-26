"""Parser for 'show bgp group summary' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.juniper_junos._bgp_tables import (
    RIB,
    RIB_COUNTS,
    GroupName,
    GroupTotals,
    RibPrefixEntry,
    rib_counts,
    split_totals,
)
from muninn.parsers.juniper_junos._route_output import (
    COUNT,
    TableName,
    counters,
    insert_unique,
    output_lines,
    unwrap,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_bgp_group_summary import (
        ShowBgpGroupSummaryResultWithNulls,
    )


class GroupEntry(TypedDict):
    """Peer counts and optional per-table prefix counts."""

    type: str
    total_peers: NotRequired[int]
    established: NotRequired[int]
    ribs: NotRequired[dict[TableName, RibPrefixEntry]]


class RibTotals(RibPrefixEntry):
    """Overall RIB totals split by external and internal peers."""

    external: RibPrefixEntry
    internal: RibPrefixEntry


class ShowBgpGroupSummaryResult(TypedDict):
    """Groups and total prefix counts by RIB."""

    groups: dict[GroupName, GroupEntry]
    totals: GroupTotals
    ribs: NotRequired[dict[TableName, RibTotals]]


_HEADER = "Group Type Peers Established Active/Received/Accepted/Damped"
_TOTAL_RIB = re.compile(
    rf"{RIB.pattern}\s+External:\s+{RIB_COUNTS}\s+Internal:\s+{RIB_COUNTS}"
)
_GROUP_ROW = rf"(\S+)\s+({COUNT})\s+({COUNT})"


def _groups(rows: list[str]) -> dict[str, GroupEntry]:
    groups: dict[str, GroupEntry] = {}
    current = None
    for line in unwrap(rows, r"\S+", _GROUP_ROW):
        if m := re.fullmatch(rf"(\S+)\s+{_GROUP_ROW}", line):
            values = counters(("total_peers", "established"), m.groups()[2:])
            current = cast(GroupEntry, {"type": m[2], **values})
            insert_unique(groups, m[1], current, line)
        elif current is not None and (m := RIB.fullmatch(line)):
            insert_unique(
                current.setdefault("ribs", {}), m[1], rib_counts(m.groups()[1:]), line
            )
        else:
            raise ValueError(f"Unexpected BGP group row: {line}")
    return groups


@register(OS.JUNIPER_JUNOS, "show bgp group summary")
class ShowBgpGroupSummaryParser(
    BaseParser[ShowBgpGroupSummaryResult, "ShowBgpGroupSummaryResultWithNulls"]
):
    """Parse Junos BGP group summary output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpGroupSummaryResult:
        """Read peer totals and per-group prefix counts."""
        lines, totals, rows = split_totals(output_lines(output))
        if not lines or " ".join(lines[0].split()) != _HEADER:
            raise ValueError("Missing BGP group header")
        result = ShowBgpGroupSummaryResult(groups=_groups(lines[1:]), totals=totals)
        for line in rows:
            if not (m := _TOTAL_RIB.fullmatch(line)):
                raise ValueError(f"Invalid group RIB totals: {line}")
            rib = RibTotals(
                **rib_counts(m.groups()[1:5]),
                external=rib_counts(m.groups()[5:9]),
                internal=rib_counts(m.groups()[9:]),
            )
            insert_unique(result.setdefault("ribs", {}), m[1], rib, line)
        return result
