"""Parse IOS-XE module host interface statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import (
    add,
    blocks,
    cli_lines,
    counter_value,
    named_blocks,
)
from muninn.parsers.iosxe._platform_module_stats import counter_rows
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_subslot_module_host_if_statistics import (  # noqa: E501
        ShowPlatformHardwareSubslotModuleHostIfStatisticsResultWithNulls,
    )

FrameType = Annotated[str, SchemaDoc("Frame or error counter label.")]
FrameSize = Annotated[str, SchemaDoc("Frame size or size range.")]
FlowName = Annotated[str, SchemaDoc("Flow aggregation name.")]


class FrameCounters(TypedDict):
    """Reported receive and transmit columns."""

    rx_frames: NotRequired[int]
    rx_bytes: NotRequired[int]
    tx_frames: NotRequired[int]
    tx_bytes: NotRequired[int]


class FlowCounters(TypedDict):
    """Forwarding and drop statistics for one flow aggregation."""

    packets_forwarded: NotRequired[int]
    bytes_forwarded: NotRequired[int]
    fpb_drop: NotRequired[int]
    mtu_drop: NotRequired[int]
    tx_q_drop: NotRequired[int]


class ShowPlatformHardwareSubslotModuleHostIfStatisticsResult(TypedDict):
    """GE and flow aggregation statistics for the BP switch."""

    ge_statistics: dict[FrameType, FrameCounters]
    total_frames: NotRequired[dict[FrameSize, int]]
    flow_aggregation: NotRequired[dict[FlowName, FlowCounters]]


def _frames(header: str, lines: list[str]) -> dict[str, FrameCounters]:
    labels = ("Rx frames", "Rx Bytes", "Tx frames", "Tx Bytes")
    if re.split(r"\s{2,}", header.strip()) != list(labels):
        raise ValueError(f"Expected frame columns: {header}")
    # Some rows contain just one value, which can be in either frame column.
    starts = [header.index(label) for label in labels]
    entries: dict[str, FrameCounters] = {}
    for line, name, cells in counter_rows(lines, starts):
        values: dict[str, int] = {}
        for label, raw in zip(labels, cells, strict=True):
            if (count := counter_value(raw, line)) is not None:
                values[label.lower().replace(" ", "_")] = count
        add(entries, name, cast(FrameCounters, values), line)
    if not entries:
        raise ValueError("Missing frame counters")
    return entries


def _totals(lines: list[str]) -> dict[str, int]:
    totals: dict[str, int] = {}
    for line in lines:
        if not (match := re.fullmatch(r"(\d+(?:\s*~\s*\d+)?)\s+(.+)", line)):
            raise ValueError(f"Invalid frame total: {line}")
        if (count := counter_value(match[2], line)) is not None:
            add(totals, match[1], count, line)
    return totals


_FLOW_ROWS = (
    (
        rf"pkt fowarded:({NUMBER}) bytes forwarded:({NUMBER})",
        ("packets_forwarded", "bytes_forwarded"),
    ),
    (
        rf"fpb drop:({NUMBER}) mtu drop:({NUMBER}) tx_q drop:({NUMBER})",
        ("fpb_drop", "mtu_drop", "tx_q_drop"),
    ),
)


def _flows(lines: list[str]) -> dict[str, FlowCounters]:
    flows: dict[str, FlowCounters] = {}
    for heading, rows in blocks(lines, r".+ FA(?: \(.+\))?"):
        fields: dict[str, int] = {}
        for line in rows:
            for pattern, keys in _FLOW_ROWS:
                if match := re.fullmatch(pattern, line):
                    for key, raw in zip(keys, match.groups(), strict=True):
                        if (count := counter_value(raw, line)) is not None:
                            add(fields, key, count, line)
                    break
            else:
                raise ValueError(f"Invalid flow counters: {line}")
        if not rows:
            raise ValueError(f"Missing flow counters: {heading[0]}")
        add(flows, heading[0], cast(FlowCounters, fields), heading[0])
    return flows


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware subslot (?P<subslot>\d+/\d+) module host-if statistics",
    doc_template="show platform hardware subslot <subslot> module host-if statistics",
)
class ShowPlatformHardwareSubslotModuleHostIfStatisticsParser(
    BaseParser[
        ShowPlatformHardwareSubslotModuleHostIfStatisticsResult,
        "ShowPlatformHardwareSubslotModuleHostIfStatisticsResultWithNulls",
    ]
):
    """Parse module host interface statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareSubslotModuleHostIfStatisticsResult:
        """Read module host interface statistics."""
        lines = [
            line
            for line in cli_lines(output, aligned=True)
            if not SEPARATOR_DASH_RE.fullmatch(line.strip())
        ]
        if (
            len(lines) < 2
            or lines[0].strip() != "GE (connecting to BP switch) statistics"
        ):
            raise ValueError(f"Expected GE statistics: {lines[:1]}")
        headings = re.compile(
            r"(GE \(connecting to BP switch\) statistics|Total frames"
            r"|Flow Aggregation to BP switch)"
        )
        sections = named_blocks(lines, headings, keep_spacing=True)
        for heading, rows in sections.items():
            if not rows:
                raise ValueError(f"Missing statistics under {heading}")
        ge = sections[lines[0].strip()]
        result = ShowPlatformHardwareSubslotModuleHostIfStatisticsResult(
            ge_statistics=_frames(ge[0], ge[1:])
        )
        if totals := sections.get("Total frames"):
            result["total_frames"] = _totals([line.strip() for line in totals])
        if flows := sections.get("Flow Aggregation to BP switch"):
            result["flow_aggregation"] = _flows([line.strip() for line in flows])
        return result
