"""Parse IOS-XE show segment-routing mpls connected-prefix-sid-map ipv4."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import AreaId, Prefix, SchemaDoc
from muninn.tags import ParserTag

from ._mpls import MplsLines, has_value
from ._segment_routing import check_key, columns, sr_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_segment_routing_mpls_connected_prefix_sid_map import (
        ShowSegmentRoutingMplsConnectedPrefixSidMapResultWithNulls,
    )

Algorithm = Annotated[str, SchemaDoc("Algorithm printed in the map heading.")]
Protocol = Annotated[str, SchemaDoc("Advertising protocol.")]
RouterId = Annotated[str, SchemaDoc("Source router ID.")]


class PrefixSid(TypedDict, total=False):
    """Prefix SID and its label block attributes."""

    sid: int
    type: str
    range: int
    flags: str
    srgb: str


Advertisements = dict[Protocol, dict[AreaId, dict[RouterId, PrefixSid]]]


class AlgorithmMaps(TypedDict):
    """Connected and protocol advertisement tables for one algorithm."""

    connected: NotRequired[dict[Prefix, PrefixSid]]
    protocol_advertisements: NotRequired[dict[Prefix, Advertisements]]


class ShowSegmentRoutingMplsConnectedPrefixSidMapResult(TypedDict):
    """Connected prefix SID maps by algorithm."""

    algorithms: dict[Algorithm, AlgorithmMaps]


_HEADER = r"Prefix/masklen\s+SID\s+Type\s+Range\s+Flags\s+SRGB"
_ROW = rf"(?P<data>(?P<prefix>{IPV4_PREFIX})\s+.+?)"
_SOURCE = rf"\s+(\S+) Area (\S+) ({IPV4_ADDRESS})"


def _entry(header: str, row: re.Match[str]) -> PrefixSid:
    prefix, sid, kind, size, flags, srgb = columns(header, row["data"], right=True)
    if prefix != row["prefix"] or not (
        has_value(sid) or has_value(kind) or has_value(size)
    ):
        raise ValueError(f"Invalid prefix SID: {row[0]}")
    entry = PrefixSid()
    try:
        if has_value(sid):
            entry["sid"] = int(sid)
        if has_value(size):
            entry["range"] = int(size)
    except ValueError as exc:
        raise ValueError(f"Invalid prefix SID: {row[0]}") from exc
    if has_value(kind):
        entry["type"] = kind
    if has_value(flags):
        entry["flags"] = flags
    if has_value(srgb):
        entry["srgb"] = srgb
    return entry


def _connected(lines: MplsLines) -> dict[str, PrefixSid]:
    header = lines.take(_HEADER)
    prefixes: dict[str, PrefixSid] = {}
    while row := lines.accept(_ROW):
        check_key(prefixes, row["prefix"], row[0])
        prefixes[row["prefix"]] = _entry(header[0], row)
    return prefixes


def _advertisements(lines: MplsLines) -> dict[str, Advertisements]:
    header = lines.take(f"({_HEADER})" + r"\s+Source")
    prefixes: dict[str, Advertisements] = {}
    while row := lines.accept(_ROW + _SOURCE):
        areas = prefixes.setdefault(row["prefix"], {}).setdefault(row[3], {})
        routers = areas.setdefault(row[4], {})
        check_key(routers, row[5], row[0])
        routers[row[5]] = _entry(header[1], row)
    return prefixes


@register(OS.CISCO_IOSXE, "show segment-routing mpls connected-prefix-sid-map ipv4")
class ShowSegmentRoutingMplsConnectedPrefixSidMapParser(
    BaseParser[
        ShowSegmentRoutingMplsConnectedPrefixSidMapResult,
        "ShowSegmentRoutingMplsConnectedPrefixSidMapResultWithNulls",
    ]
):
    """Parse IOS-XE connected prefix SID maps."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSegmentRoutingMplsConnectedPrefixSidMapResult:
        """Read each algorithm's tables, including explicitly empty maps."""
        lines = sr_lines(output)
        algorithms: dict[str, AlgorithmMaps] = {}
        while lines.line:
            row = lines.take(r"PREFIX_SID_(CONN|PROTOCOL_ADV)_MAP\s+(ALGO_\d+)")
            maps = algorithms.setdefault(row[2], AlgorithmMaps())
            if row[1] == "CONN":
                check_key(maps, "connected", row[0])
                maps["connected"] = _connected(lines)
            else:
                check_key(maps, "protocol_advertisements", row[0])
                maps["protocol_advertisements"] = _advertisements(lines)
        if not algorithms:
            raise ValueError("Missing prefix SID maps")
        return {"algorithms": algorithms}
