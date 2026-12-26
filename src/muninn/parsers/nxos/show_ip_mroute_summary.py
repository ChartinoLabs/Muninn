"""Parse 'show ip mroute summary' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._mroute import RouteTotals, totals
from muninn.parsers.nxos._multicast import (
    COUNT,
    DECIMAL,
    aligned,
    blocks,
    insert,
    present,
    vrf_blocks,
)
from muninn.parsers.nxos._tables import wrapped
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_mroute_summary import (
        ShowIpMrouteSummaryResultWithNulls,
    )

SummarySource = Annotated[
    str, SchemaDoc("Source address or (*,G) for the shared tree.")
]


class SourceStats(TypedDict, total=False):
    """Traffic counters with the bit rate in its printed unit."""

    packets: int
    bytes: int
    aps: int
    pps: int
    bit_rate_bps: NotRequired[float]
    bit_rate_kbps: NotRequired[float]
    bit_rate_mbps: NotRequired[float]
    bit_rate_gbps: NotRequired[float]
    bit_rate_tbps: NotRequired[float]
    oifs: int


class GroupStats(TypedDict):
    """Source count and per-source statistics."""

    source_count: NotRequired[int]
    sources: dict[SummarySource, SourceStats]


class Summary(RouteTotals):
    """Multicast route summary for one VRF."""

    route_statistics: NotRequired[str]
    group_count: NotRequired[int]
    rough_average_sources_per_group: NotRequired[float]
    groups: NotRequired[dict[Prefix, GroupStats]]


class ShowIpMrouteSummaryResult(TypedDict):
    """Multicast route summaries by VRF."""

    vrfs: dict[VrfName, Summary]


_IPV6 = r"[0-9A-Fa-f]*:[0-9A-Fa-f:]+"
_GROUP = re.compile(rf"Group: ({IPV4_PREFIX}|{_IPV6}/\d+), Source count: ({COUNT})")
_COUNTS = re.compile(
    rf"Group count: ({COUNT}), rough average sources per group: ({DECIMAL})"
)
_SOURCE = re.compile(
    rf"(\(\*,G\)|{IPV4_ADDRESS}|{_IPV6})\s+({COUNT})\s+({COUNT})\s+({COUNT})\s+({COUNT})\s+"
    rf"({DECIMAL})(?:\s+([kmgt]?bps))?\s+({COUNT})"
)


def _source_row(line: str, starts: tuple[int, ...]) -> str:
    # A full-width IPv6 source can run into the packet counter. Split only
    # when the remaining columns form a complete statistics row.
    if starts and ":" in line and not _SOURCE.fullmatch(line):
        end = starts[1]
        if re.fullmatch(_IPV6, line[:end]) and re.match(r"\d+\s", line[end:]):
            split = line[:end] + " " + line[end:]
            if _SOURCE.fullmatch(split):
                return split
    return aligned(line, starts, r"\S+(?:\s+[kmgt]?bps\b)?")


def _sources(rows: list[str]) -> dict[str, SourceStats]:
    sources: dict[str, SourceStats] = {}
    starts: tuple[int, ...] = ()
    for line in wrapped(rows, _SOURCE.pattern):
        if " ".join(line.split()) == "Source packets bytes aps pps bit-rate oifs":
            starts = tuple(m.start() for m in re.finditer(r"\S+", line))
            continue
        # Keep the rate and its unit together when locating empty columns.
        row = _source_row(line, starts)
        m = _SOURCE.fullmatch(row)
        if not m or (present(m[6]) and not m[7]):
            raise ValueError(f"Invalid multicast source: {line}")
        entry: dict[str, int | float] = {
            name: int(m[i])
            for i, name in (
                (2, "packets"),
                (3, "bytes"),
                (4, "aps"),
                (5, "pps"),
                (8, "oifs"),
            )
            if present(m[i])
        }
        if present(m[6]):
            entry[f"bit_rate_{m[7]}"] = float(m[6])
        insert(sources, m[1], cast(SourceStats, entry), line)
    return sources


def _summary(rows: list[str]) -> Summary:
    status = None
    if rows and rows[0].startswith("Route Statistics "):
        status = rows.pop(0).removeprefix("Route Statistics ")
    for index in range(len(rows)):
        if counts := _COUNTS.fullmatch(rows[index]):
            break
    else:
        raise ValueError(f"Missing multicast group count: {rows}")
    summary: Summary = {**totals(rows[:index])}
    if present(counts[1]):
        summary["group_count"] = int(counts[1])
    if present(counts[2]):
        summary["rough_average_sources_per_group"] = float(counts[2])
    if status and present(status):
        summary["route_statistics"] = status
    if summary.get("group_count") == 0:
        summary["groups"] = {}
    for group, body in blocks(rows[index + 1 :], _GROUP):
        entry: GroupStats = {"sources": _sources(body)}
        if present(group[2]):
            entry["source_count"] = int(group[2])
        insert(summary.setdefault("groups", {}), group[1], entry, group[0])
    return summary


@register(OS.CISCO_NXOS, "show ipv6 mroute summary count")
@register(
    OS.CISCO_NXOS,
    r"show ipv6 mroute summary(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show ipv6 mroute summary [vrf <vrf>]",
)
@register(OS.CISCO_NXOS, "show ip mroute summary count")
@register(
    OS.CISCO_NXOS,
    rf"show ip mroute (?P<group>{IPV4_ADDRESS}) summary",
    doc_template="show ip mroute <group> summary",
)
@register(
    OS.CISCO_NXOS,
    r"show ip mroute summary(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show ip mroute summary [vrf <vrf>]",
)
class ShowIpMrouteSummaryParser(
    BaseParser[ShowIpMrouteSummaryResult, "ShowIpMrouteSummaryResultWithNulls"]
):
    """Parse 'show ip mroute summary' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpMrouteSummaryResult:
        """Parse 'show ip mroute summary' output."""
        vrfs: dict[str, Summary] = {}
        for name, rows in vrf_blocks(output, "IP(?:v6)? Multicast Routing Table"):
            insert(vrfs, name, _summary(rows), name)
        if not vrfs:
            raise ValueError("No multicast route summaries")
        return {"vrfs": vrfs}
