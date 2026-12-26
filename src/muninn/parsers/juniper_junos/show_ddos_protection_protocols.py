"""Parse Junos 'show ddos-protection protocols <protocol>' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._output import (
    NUMBER,
    insert,
    match_row,
    output_lines,
    sections,
    table_rows,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_ddos_protection_protocols import (
        ShowDdosProtectionProtocolsResultWithNulls,
    )


ProtocolGroup = Annotated[str, SchemaDoc("DDoS protocol group.")]
PacketType = Annotated[str, SchemaDoc("Packet type within a protocol group.")]
AggregationLevel = Annotated[str, SchemaDoc("Flow aggregation level.")]
Slot = Annotated[str, SchemaDoc("FPC slot number.")]


class Policer(TypedDict):
    """Configured aggregate or individual packet limits."""

    bandwidth_pps: NotRequired[int]
    burst_packets: NotRequired[int]
    priority: NotRequired[str]
    recover_time_seconds: NotRequired[int]
    enabled: NotRequired[bool]
    bypass_aggregate: NotRequired[bool]


class Level(TypedDict):
    """Flow detection settings at one aggregation level."""

    detection_mode: NotRequired[str]
    control_mode: NotRequired[str]
    flow_rate_pps: NotRequired[int]


class FlowDetection(TypedDict):
    """Detection timers, controls, and per-level flow rates."""

    detection_mode: NotRequired[str]
    detect_time_seconds: NotRequired[int]
    log_flows: NotRequired[bool]
    recover_time_seconds: NotRequired[int]
    timeout_flows: NotRequired[bool]
    timeout_time_seconds: NotRequired[int]
    aggregation_levels: NotRequired[dict[AggregationLevel, Level]]


class FlowCount(TypedDict):
    """Current and cumulative flow counts."""

    current: NotRequired[int]
    total_detected: NotRequired[int]
    state: NotRequired[str]


class Traffic(TypedDict):
    """Traffic and violations reported system-wide, on the RE, or on an FPC."""

    bandwidth_percent: NotRequired[int]
    bandwidth_pps: NotRequired[int]
    burst_percent: NotRequired[int]
    burst_packets: NotRequired[int]
    state: NotRequired[str]
    hostbound_queue: NotRequired[int]
    bandwidth_status: NotRequired[str]
    policer_status: NotRequired[str]
    fpcs_with_excess_traffic: NotRequired[int]
    last_violation_started_at: NotRequired[str]
    last_violation_ended_at: NotRequired[str]
    last_violation_duration: NotRequired[str]
    violations: NotRequired[int]
    received: NotRequired[int]
    arrival_rate_pps: NotRequired[int]
    dropped: NotRequired[int]
    max_arrival_rate_pps: NotRequired[int]
    dropped_by_individual_policers: NotRequired[int]
    dropped_by_aggregate_policer: NotRequired[int]
    dropped_by_flow_suppression: NotRequired[int]
    flow_counts: NotRequired[dict[AggregationLevel, FlowCount]]


class Packet(TypedDict):
    """Configuration and statistics for one packet type."""

    description: str
    individual_policer: NotRequired[Policer]
    aggregate_policer: NotRequired[Policer]
    flow_detection: NotRequired[FlowDetection]
    system_wide: NotRequired[Traffic]
    routing_engine: NotRequired[Traffic]
    fpc_slots: NotRequired[dict[Slot, Traffic]]


class ShowDdosProtectionProtocolsResult(TypedDict):
    """Summary counts and detailed protection data by group and packet type."""

    packet_types: NotRequired[int]
    modified: NotRequired[int]
    received_traffic: NotRequired[int]
    currently_violated: NotRequired[int]
    currently_tracked_flows: NotRequired[int]
    total_detected_flows: NotRequired[int]
    protocol_groups: dict[ProtocolGroup, dict[PacketType, Packet]]


_SUMMARY = (
    rf"Packet types: (?P<packet_types>{NUMBER}), Modified: (?P<modified>{NUMBER}), "
    rf"Received traffic: (?P<received_traffic>{NUMBER}), "
    rf"Currently violated: (?P<currently_violated>{NUMBER})",
    rf"Currently tracked flows: (?P<currently_tracked_flows>{NUMBER}), "
    rf"Total detected flows: (?P<total_detected_flows>{NUMBER})",
)
_POLICER = (
    rf"Bandwidth: (?P<bandwidth_pps>{NUMBER}) pps",
    rf"Burst: (?P<burst_packets>{NUMBER}) packets",
    r"Priority: (?P<priority>.+)",
    rf"Recover time: (?P<recover_time_seconds>{NUMBER}) seconds",
    r"Enabled: (?P<enabled>\S+)",
    r"Bypass aggregate: (?P<bypass_aggregate>\S+)",
)
_DETECTION = (
    r"Detection mode: (?P<detection_mode>\S+) Detect "
    rf"time: (?P<detect_time_seconds>{NUMBER}) seconds",
    r"Log flows: (?P<log_flows>\S+) Recover time: "
    rf"(?P<recover_time_seconds>{NUMBER}) seconds",
    r"Timeout flows: (?P<timeout_flows>\S+) Timeout "
    rf"time: (?P<timeout_time_seconds>{NUMBER}) seconds",
)
_TRAFFIC = (
    rf"Bandwidth: (?P<bandwidth_pps>{NUMBER}) pps, Burst: "
    rf"(?P<burst_packets>{NUMBER}) packets, (?P<state>.+)",
    rf"Bandwidth: (?P<bandwidth_percent>{NUMBER})% "
    rf"\((?P<bandwidth_pps>{NUMBER}) pps\), "
    rf"Burst: (?P<burst_percent>{NUMBER})% \((?P<burst_packets>{NUMBER}) packets\), "
    r"(?P<state>.+)",
    rf"Hostbound queue (?P<hostbound_queue>{NUMBER})",
    r"(?:Aggregate bandwidth|Bandwidth) is (?P<bandwidth_status>.+)",
    r"(?:Aggregate policer|Policer) is (?P<policer_status>.+)",
    r"No\. of FPCs that have received excess "
    rf"traffic: (?P<fpcs_with_excess_traffic>{NUMBER})",
    r"Last violation started at: (?P<last_violation_started_at>.+)",
    r"Last violation ended at: (?P<last_violation_ended_at>.+)",
    r"Duration of last violation: (?P<last_violation_duration>\S+) "
    rf"Number of violations: (?P<violations>{NUMBER})",
    rf"Received: (?P<received>{NUMBER}) "
    rf"Arrival rate: (?P<arrival_rate_pps>{NUMBER}) pps",
    rf"Dropped: (?P<dropped>{NUMBER}) Max arrival rate: "
    rf"(?P<max_arrival_rate_pps>{NUMBER}) pps",
    rf"Dropped by individual policers: (?P<dropped_by_individual_policers>{NUMBER})",
    rf"Dropped by aggregate policer: (?P<dropped_by_aggregate_policer>{NUMBER})",
    rf"Dropped by flow suppression: (?P<dropped_by_flow_suppression>{NUMBER})",
)
_SWITCHES = {"enabled", "bypass_aggregate", "log_flows", "timeout_flows"}
_TEXT = {
    "priority",
    "state",
    "detection_mode",
    "bandwidth_status",
    "policer_status",
    "last_violation_started_at",
    "last_violation_ended_at",
    "last_violation_duration",
}


def _value(field: str, raw: str, line: str) -> str | int | bool:
    if field in _SWITCHES:
        if raw.lower() not in {"yes", "no"}:
            raise ValueError(f"Invalid switch: {line}")
        return raw.lower() == "yes"
    return raw if field in _TEXT else int(raw)


def _fields(lines: list[str], patterns: tuple[str, ...]) -> dict[str, object]:
    result: dict[str, object] = {}
    for line in lines:
        text = " ".join(line.split())
        for pattern in patterns:
            if match := re.fullmatch(pattern, text):
                for field, raw in match.groupdict().items():
                    if populated(raw):
                        insert(result, field, _value(field, raw, line), line)
                break
        else:
            raise ValueError(f"Invalid DDoS field: {line}")
    return result


def _detection(lines: list[str]) -> FlowDetection:
    heading = "Flow aggregation level configuration:"
    index = lines.index(heading) if heading in lines else len(lines)
    result = cast(FlowDetection, _fields(lines[:index], _DETECTION))
    if index < len(lines):
        levels: dict[str, Level] = {}
        for line in table_rows(
            lines[index + 1 :],
            "Aggregation level Detection mode Control mode Flow rate",
        ):
            row = match_row(
                re.compile(rf"(.+?)\s+(\S+)\s+(\S+)\s+({NUMBER}) pps"), line
            )
            entry = Level()
            if populated(row[2]):
                entry["detection_mode"] = row[2]
            if populated(row[3]):
                entry["control_mode"] = row[3]
            if populated(row[4]):
                entry["flow_rate_pps"] = int(row[4])
            insert(levels, row[1], entry, line)
        result["aggregation_levels"] = levels
    return result


def _traffic(lines: list[str]) -> Traffic:
    heading = "Flow counts:"
    index = lines.index(heading) if heading in lines else len(lines)
    result = cast(Traffic, _fields(lines[:index], _TRAFFIC))
    if index < len(lines):
        counts: dict[str, FlowCount] = {}
        for line in table_rows(
            lines[index + 1 :], "Aggregation level Current Total detected State"
        ):
            row = match_row(
                re.compile(rf"(.+?)\s+({NUMBER})\s+({NUMBER})(?:\s+(.+))?"), line
            )
            entry = FlowCount()
            if populated(row[2]):
                entry["current"] = int(row[2])
            if populated(row[3]):
                entry["total_detected"] = int(row[3])
            if populated(row[4]):
                entry["state"] = row[4]
            insert(counts, row[1], entry, line)
        result["flow_counts"] = counts
    return result


_SECTION = re.compile(
    r"(Aggregate policer|Individual policer|Flow detection) configuration:"
    r"|(?:(System-wide|Routing Engine)|FPC slot (\d+)) information:"
)
_GROUP = re.compile(r"Protocol Group:\s+(.+)")
_PACKET = re.compile(r"Packet type:\s+(\S+) \((.+)\)")


def _packet(description: str, lines: list[str]) -> Packet:
    packet = Packet(description=description)
    if not lines:
        return packet
    for header, rows in sections(lines, _SECTION):
        if not rows:
            raise ValueError(f"Missing data under {header[0]}")
        if header[3]:
            insert(
                packet.setdefault("fpc_slots", {}), header[3], _traffic(rows), header[0]
            )
            continue
        key = (header[1] or header[2]).lower().replace("-", "_").replace(" ", "_")
        if key == "flow_detection":
            values = _detection(rows)
        elif header[1]:
            values = cast(Policer, _fields(rows, _POLICER))
        else:
            values = _traffic(rows)
        insert(cast(dict[str, object], packet), key, values, header[0])
    return packet


@register(
    OS.JUNIPER_JUNOS,
    r"show ddos-protection protocols (?P<protocol>[^\s|]+) (?P<packet_type>[^\s|]+)",
    doc_template="show ddos-protection protocols <protocol> <packet-type>",
)
@register(
    OS.JUNIPER_JUNOS,
    r"show ddos-protection protocols (?P<protocol>[^\s|]+)",
    doc_template="show ddos-protection protocols <protocol>",
)
class ShowDdosProtectionProtocolsParser(
    BaseParser[
        ShowDdosProtectionProtocolsResult, "ShowDdosProtectionProtocolsResultWithNulls"
    ]
):
    """Parse Junos DDoS protocol protection details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDdosProtectionProtocolsResult:
        """Read summary fields, packet types, and optional per-slot statistics."""
        lines = output_lines(output, r"show ddos-protection protocols \S+(?: \S+)?")
        start = next(
            (i for i, line in enumerate(lines) if _GROUP.fullmatch(line)), len(lines)
        )
        summary = [
            line for line in lines[:start] if line != "* = User configured value"
        ]
        result = cast(ShowDdosProtectionProtocolsResult, _fields(summary, _SUMMARY))
        result["protocol_groups"] = {}
        for group, rows in sections(lines[start:], _GROUP):
            packets: dict[str, Packet] = {}
            for header, body in sections(rows, _PACKET):
                insert(packets, header[1], _packet(header[2], body), header[0])
            insert(result["protocol_groups"], group[1], packets, group[0])
        return result
