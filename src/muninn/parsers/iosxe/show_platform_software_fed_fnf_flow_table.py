"""Parse IOS-XE FNF cached flow tables."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import report, values
from ._fields import CELL, add, number_fields
from ._qfp_fields import flag
from ._security import NUMBER, Lines, table_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_fnf_flow_table import (
        ShowPlatformSoftwareFedFnfFlowTableResultWithNulls,
    )

FlowId = Annotated[str, SchemaDoc("FNF cache flow ID.")]


class Flow(TypedDict, total=False):
    """Cached flow endpoints, counters, times, and AVC attributes."""

    source: str
    destination: str
    protocol: str
    src_port: int
    dst_port: int
    packet_count: int
    byte_count: int
    create_time: str
    last_hit: str
    direction: str
    hw_app_id: str
    wdavc_del: bool | str
    wdavc_aware: bool | str


class Summary(TypedDict, total=False):
    """Reported cache and stale flow counts."""

    total_flows_in_cache: int
    displayed: int
    stale_flows: int


class StaleNote(TypedDict, total=False):
    """Separate stale flow diagnostic."""

    flows: int
    packets: int
    bytes: int


class ShowPlatformSoftwareFedFnfFlowTableResult(TypedDict):
    """Flow cache data with optional monitor range and stale flow note."""

    monitor_id: NotRequired[str]
    asic: NotRequired[str]
    range_start: NotRequired[int]
    range_end: NotRequired[int]
    start_index: NotRequired[int]
    num_flows: NotRequired[int]
    flows: dict[FlowId, Flow]
    summary: Summary
    stale_note: NotRequired[StaleNote]
    status: NotRequired[str]


_MONITOR = r"Monitor ID: (\d+), ASIC: (\d+)"
_RANGE = r"Range: (\d+) to (\d+)"
_HEADER = (
    r"FlowID\s+(?:Source IP\s+Dest IP|Source\s+Destination)\s+Proto\s+"
    r"SrcPort\s+DstPort\s+PktCnt\s+ByteCnt\s+CreateTime\s+LastHit"
    r"(?:\s+(Dir)(?:\s+(WDAVC_Del)\s+WDAVC_Aware\s+HW_AppID)?)?"
)
_FLOW = (
    rf"(\d+)\s+(?P<source>{CELL})\s+(?P<destination>{CELL})\s+(?P<protocol>{CELL})"
    rf"\s+(?P<src_port>{CELL})\s+(?P<dst_port>{CELL})\s+(?P<packet_count>{CELL})"
    rf"\s+(?P<byte_count>{CELL})\s+(?P<create_time>{CELL})\s+(?P<last_hit>{CELL})"
)
_AVC = rf"\s+(?P<wdavc_del>{CELL})\s+(?P<wdavc_aware>{CELL})\s+(?P<hw_app_id>{CELL})"


def _header(
    lines: Lines, result: ShowPlatformSoftwareFedFnfFlowTableResult
) -> tuple[str, str]:
    if monitor := lines.take("Internal Flow Monitors for AVC - " + _MONITOR):
        limits = lines.expect(_RANGE + r" \(start_index: (\d+), num_flows: (\d+)\)")
        lines.expect("Internal Flow Monitors from FED Cache for AVC:")
        repeated = lines.expect(_MONITOR + ", " + _RANGE)
        if repeated.groups() != monitor.groups() + limits.groups()[:2]:
            raise ValueError(f"Conflicting AVC range: {repeated[0]}")
        result.update(
            monitor_id=monitor[1],
            asic=monitor[2],
            range_start=int(limits[1]),
            range_end=int(limits[2]),
            start_index=int(limits[3]),
            num_flows=int(limits[4]),
        )
    if title := lines.take(r"Flow Table for ASIC (\d+) - Direct from FED Cache:"):
        if "asic" in result and result["asic"] != title[1]:
            raise ValueError(f"Conflicting ASIC: {title[0]}")
        result["asic"] = title[1]
    header = lines.expect(_HEADER)
    labels = header[0].replace("Source IP", "Source_IP").replace("Dest IP", "Dest_IP")
    return (
        labels,
        _FLOW
        + (rf"\s+(?P<direction>{CELL})" if header[1] else "")
        + (_AVC if header[2] else ""),
    )


def _flow(row: re.Match[str]) -> Flow:
    entry = cast(
        Flow, values(row, "src_port", "dst_port", "packet_count", "byte_count")
    )
    if "wdavc_del" in entry:
        entry["wdavc_del"] = flag(str(entry["wdavc_del"]))
    if "wdavc_aware" in entry:
        entry["wdavc_aware"] = flag(str(entry["wdavc_aware"]))
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) fnf "
    r"flow-table mon-id (?P<mon_id>\d+) asic (?P<asic>\d+) "
    r"start-index (?P<start_index>\d+) num-flows (?P<num_flows>\d+)",
    doc_template=(
        "show platform software fed switch <switch> fnf flow-table "
        "mon-id <mon-id> asic <asic> start-index <start-index> "
        "num-flows <num-flows>"
    ),
)
class ShowPlatformSoftwareFedFnfFlowTableParser(
    BaseParser[
        ShowPlatformSoftwareFedFnfFlowTableResult,
        "ShowPlatformSoftwareFedFnfFlowTableResultWithNulls",
    ]
):
    """Parse FNF cached flow tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedFnfFlowTableResult:
        """Read FNF cached flow tables."""
        lines = report(output)
        flows: dict[str, Flow] = {}
        result = ShowPlatformSoftwareFedFnfFlowTableResult(flows=flows, summary={})
        header, pattern = _header(lines, result)
        while lines.rows and not lines.next_line.startswith("Summary:"):
            line = lines.rows.popleft()
            cells = table_fields(line, header)
            row = re.fullmatch(pattern, " ".join(cell or "-" for cell in cells))
            if not row or not any(cells[4:]):
                raise ValueError(f"Invalid FNF flow: {line}")
            add(flows, row[1], _flow(row), row[0])
        summary = lines.expect(
            rf"Summary: Total flows in cache: {NUMBER} \| Displayed: {NUMBER} "
            rf"\| Stale flows: {NUMBER}"
        )
        result["summary"] = cast(
            Summary,
            number_fields(summary, "total_flows_in_cache", "displayed", "stale_flows"),
        )
        if note := lines.take(
            rf"Note: {NUMBER} stale flows detected \({NUMBER} pkts, {NUMBER} bytes\)\."
        ):
            result["stale_note"] = cast(
                StaleNote, number_fields(note, "flows", "packets", "bytes")
            )
        if status := lines.take(
            "Internal AVC flow monitor data successfully retrieved from FED cache"
        ):
            result["status"] = status[0]
        lines.finish()
        return result
