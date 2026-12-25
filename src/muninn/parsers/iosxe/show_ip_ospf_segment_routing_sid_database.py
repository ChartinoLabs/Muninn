"""Parser for 'show ip ospf segment-routing sid-database' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospf import (
    NUMBER,
    check_key,
    processes,
    reported,
    table_rows,
    table_values,
)
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import OspfProcessId, Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_ospf_segment_routing_sid_database import (
        ShowIpOspfSegmentRoutingSidDatabaseResultWithNulls,
    )


SegmentId = Annotated[str, SchemaDoc("Segment ID (SID).")]


class PrefixEntry(TypedDict):
    """One prefix advertised for a segment ID."""

    codes: NotRequired[str]
    advertising_router: NotRequired[str]
    area_id: NotRequired[str]
    type: NotRequired[str]
    algorithm: NotRequired[int]


class ProcessEntry(TypedDict):
    """Prefixes grouped by the printed SID column."""

    router_id: str
    sids: NotRequired[dict[SegmentId, dict[Prefix, PrefixEntry]]]


class ShowIpOspfSegmentRoutingSidDatabaseResult(TypedDict):
    """OSPF segment ID database by process."""

    processes: dict[OspfProcessId, ProcessEntry]


_HEADINGS = (
    "OSPF Segment Routing SIDs",
    "Codes: L - local, N - label not programmed,",
    "M - mapping-server",
    "SID Prefix Adv-Rtr-Id Area-Id Type Algo",
)
_ROW = re.compile(rf"(?:(\d+)\s+)?(?:\(([^)]+)\)\s+)?({IPV4_PREFIX})\s+")


def _prefix(match: re.Match[str], positions: list[int]) -> PrefixEntry:
    line = match.string
    starts = [match.start(3) + offset for offset in positions]
    router, area, kind, algo = table_values(line, match.end(), starts)
    entry: PrefixEntry = {}
    if reported(match[2]):
        entry["codes"] = match[2]
    if reported(router):
        if not re.fullmatch(IPV4_ADDRESS, router):
            raise ValueError(f"Invalid SID advertising router: {line}")
        entry["advertising_router"] = router
    if reported(area):
        entry["area_id"] = area
    if reported(kind):
        entry["type"] = kind
    if reported(algo):
        if not re.fullmatch(NUMBER, algo):
            raise ValueError(f"Invalid SID algorithm: {line}")
        entry["algorithm"] = int(algo)
    return entry


def _sids(lines: list[str]) -> dict[str, dict[str, PrefixEntry]]:
    sids: dict[str, dict[str, PrefixEntry]] = {}
    sid = None
    rows = table_rows(lines, *_HEADINGS)
    header = lines[len(_HEADINGS) - 1]
    positions = [
        header.index(name) - header.index("Prefix")
        for name in ("Adv-Rtr-Id", "Area-Id", "Type", "Algo")
    ]
    for line in rows:
        if not (match := _ROW.match(line)):
            raise ValueError(f"Invalid SID database entry: {line}")
        # A blank SID column continues the previous SID with another prefix.
        sid = match[1] or sid
        if sid is None:
            raise ValueError(f"Prefix without a SID: {line}")
        prefixes = sids.setdefault(sid, {})
        check_key(prefixes, match[3], line)
        prefixes[match[3]] = _prefix(match, positions)
    return sids


@register(OS.CISCO_IOSXE, "show ip ospf segment-routing sid-database")
class ShowIpOspfSegmentRoutingSidDatabaseParser(
    BaseParser[
        ShowIpOspfSegmentRoutingSidDatabaseResult,
        "ShowIpOspfSegmentRoutingSidDatabaseResultWithNulls",
    ]
):
    """Parse 'show ip ospf segment-routing sid-database' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfSegmentRoutingSidDatabaseResult:
        """Parse the OSPF segment-routing sid-database output."""
        result: ShowIpOspfSegmentRoutingSidDatabaseResult = {"processes": {}}
        for pid, router, lines in processes(output):
            process: ProcessEntry = {"router_id": router}
            if lines:
                process["sids"] = _sids(lines)
            result["processes"][pid] = process
        return result
