"""Parse IOS-XE QFP AppQoE statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._inspect import NUMBER, counters
from muninn.parsers.iosxe._security import PLACEHOLDER, Lines, has_value
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_appqoe_stats import (  # noqa: E501
        QfpAppqoeStatsResultWithNulls,
    )


Counter = Annotated[str, SchemaDoc("AppQoE or SDVT counter label.")]
Traffic = Annotated[str, SchemaDoc("Traffic counter label.")]
Sng = Annotated[str, SchemaDoc("Service node group number.")]
SnIndex = Annotated[
    str, SchemaDoc("SN index, including Default for ungrouped statistics.")
]


class AppNavCounts(TypedDict, total=False):
    """AppNav prints two counters separated by a slash without unit labels."""

    first: int
    second: int


class PacketCounts(TypedDict, total=False):
    """Packet and byte totals for one traffic counter."""

    packets: int
    bytes: int


class ServiceNode(TypedDict, total=False):
    """Node attributes, AppNav traffic, and SDVT statistics."""

    state: str
    ip: str
    oce_id: int
    ocev6_id: int
    del_flag: int
    key: str
    serv: int
    id: int
    ver: int
    status: int | str
    type: int | str
    appnav_stats: dict[Traffic, AppNavCounts]
    sdvt_count_stats: dict[Counter, int]
    sdvt_packet_stats: dict[Traffic, PacketCounts]
    sdvt_drop_cause_stats: dict[Counter, int]
    sdvt_errors_stats: dict[Counter, int]


class QfpAppqoeStatsResult(TypedDict):
    """Global counters and SN indices with or without a service node group."""

    global_stats: dict[Counter, int]
    sdvt_global_stats: NotRequired[dict[Counter, int]]
    sngs: NotRequired[dict[Sng, dict[SnIndex, ServiceNode]]]
    service_nodes: NotRequired[dict[SnIndex, ServiceNode]]


_NODE = (
    rf"(?:SNG:\s*({NUMBER})\s+)?SN Index \[(\d+) \(([^)]+)\)\],\s*"
    rf"IP:\s*({IPV4_ADDRESS}|{PLACEHOLDER}),\s*oce_id:\s*({NUMBER})"
    rf"(?:,\s*ocev6_id:\s*({NUMBER}))?"
)
_ATTRIBUTES = (
    rf"del ({NUMBER}),\s*(?:key ({CELL})|serv ({NUMBER})),\s*id ({NUMBER}),\s*"
    rf"ver ({NUMBER}),\s*status ({CELL}),\s*type ({CELL}),\s*sng ({NUMBER})"
)
_PAIR = rf"({NUMBER})\s*/\s*({NUMBER})"
# Some SDVT labels have an internal colon before the description.
_LABEL = r"((?:(?:decaps|Control Decaps): )?[^:]+):\s*"


def _attributes(node: ServiceNode, row: re.Match[str]) -> str | None:
    node.update(**counters(del_flag=row[1], serv=row[3] or "", id=row[4], ver=row[5]))
    if row[2] and has_value(row[2]):
        node["key"] = row[2]
    if has_value(row[6]):
        node["status"] = int(row[6]) if row[6].isdecimal() else row[6]
    if has_value(row[7]):
        node["type"] = int(row[7]) if row[7].isdecimal() else row[7]
    return row[8] if has_value(row[8]) else None


def _node(lines: Lines) -> tuple[str | None, str, ServiceNode]:
    if lines.take(r"SN Index \[Default\]"):
        return None, "Default", ServiceNode()
    header = lines.expect(_NODE)
    sng = header[1] if has_value(header[1]) else None
    node = ServiceNode(**counters(oce_id=header[5], ocev6_id=header[6] or ""))
    if has_value(header[3]):
        node["state"] = header[3]
    if has_value(header[4]):
        node["ip"] = header[4]
    if row := lines.take(_ATTRIBUTES):
        group = _attributes(node, row)
        if sng and group and sng != group:
            raise ValueError(f"Conflicting service node groups: {row[0]}")
        sng = sng or group
    return sng, header[2], node


def _appnav(first: str, second: str) -> AppNavCounts:
    return AppNavCounts(**counters(first=first, second=second))


def _stats(lines: Lines, node: ServiceNode) -> None:
    if row := lines.take(rf"APPNAV STATS:\s+toSN {_PAIR},?\s+fromSN {_PAIR}"):
        traffic = {"toSN": _appnav(row[1], row[2]), "fromSN": _appnav(row[3], row[4])}
        if drop := lines.take(rf"NoFoDrop\s+{_PAIR}"):
            traffic["NoFoDrop"] = _appnav(drop[1], drop[2])
        node["appnav_stats"] = traffic
    if lines.take("SDVT Count stats:"):
        node["sdvt_count_stats"] = lines.counts(_LABEL)
    if lines.take("SDVT Packet stats:"):
        packets: dict[str, PacketCounts] = {}
        while row := lines.take(rf"(.+?) packets\s*/\s*bytes:?\s+{_PAIR}"):
            pair = PacketCounts(**counters(packets=row[2], bytes=row[3]))
            add(packets, row[1], pair, row[0])
        node["sdvt_packet_stats"] = packets
    if lines.take("SDVT Drop Cause stats:"):
        node["sdvt_drop_cause_stats"] = lines.counts(_LABEL)
    if lines.take("SDVT Errors stats:"):
        node["sdvt_errors_stats"] = lines.counts(_LABEL)


@register(OS.CISCO_IOSXE, "show platform hardware qfp active feature appqoe stats")
@register(OS.CISCO_IOSXE, "show platform hardware qfp active feature appqoe stats all")
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp active feature "
    r"appqoe stats sng (?P<sng>\d+) all",
    doc_template="show platform hardware qfp active feature appqoe stats sng <sng> all",
)
class QfpAppqoeStatsParser(
    BaseParser[QfpAppqoeStatsResult, "QfpAppqoeStatsResultWithNulls"]
):
    """Parse AppQoE statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SDWAN}
    )

    @classmethod
    def parse(cls, output: str) -> QfpAppqoeStatsResult:
        """Read AppQoE statistics from CLI output."""
        lines = Lines(
            output,
            r"show platform hardware qfp active feature "
            r"appqoe stats(?:(?: sng \d+)? all)?",
        )
        lines.expect("APPQOE Feature Statistics:")
        lines.expect("Global:")
        result = QfpAppqoeStatsResult(global_stats=lines.counts(_LABEL))
        if lines.take("SDVT Global stats:"):
            result["sdvt_global_stats"] = lines.counts(_LABEL)
        while lines.rows:
            header = lines.next_line
            sng, index, node = _node(lines)
            _stats(lines, node)
            if sng is None:
                nodes = result.setdefault("service_nodes", {})
            else:
                nodes = result.setdefault("sngs", {}).setdefault(sng, {})
            add(nodes, index, node, header)
        if (
            not result["global_stats"]
            and "sngs" not in result
            and "service_nodes" not in result
        ):
            raise ValueError(f"Missing AppQoE counters: {lines.next_line}")
        return result
