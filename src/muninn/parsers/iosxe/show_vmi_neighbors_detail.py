"""Parse IOS-XE 'show vmi neighbors detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import CELL, add, is_placeholder, number_fields
from ._security import NUMBER, PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_vmi_neighbors_detail import (
        ShowVmiNeighborsDetailResultWithNulls,
    )


TimerIndex = Annotated[str, SchemaDoc("PADG timer index in brackets.")]
PacketType = Annotated[str, SchemaDoc("Credit packet type.")]
Direction = Annotated[str, SchemaDoc("Credit packet direction, xmit or rcvd.")]


class CurrentMetrics(TypedDict, total=False):
    """Current session readings."""

    mdr_bps: int
    cdr_bps: int
    latency_ms: int
    resource: int
    rlq: int
    load: int


class MetricRange(TypedDict, total=False):
    """Extremes and mean of a session metric."""

    max: int
    min: int
    avg: int


class Metrics(TypedDict, total=False):
    """Session metric reception and summaries."""

    total_received: int
    average_arrival_rate_ms: int
    current: CurrentMetrics
    mdr_bps: MetricRange
    cdr_bps: MetricRange
    latency_ms: MetricRange
    resource_percent: MetricRange
    rlq: MetricRange
    load_percent: MetricRange


class InterfaceStats(TypedDict, total=False):
    """Queue statistics on a VMI, virtual access, or physical interface."""

    role: str
    input_qcount: int
    input_drops: int
    output_qcount: int
    output_drops: int


class PacketCounts(TypedDict, total=False):
    """Sent and received packet counts."""

    xmit: int
    rcvd: int


class CreditPacket(TypedDict, total=False):
    """Last credit packet for a type and direction."""

    seq_num: int
    fcn: int
    bcn: int


class FlowControl(TypedDict, total=False):
    """PPPoE credits, PADG timers, and credit packet details."""

    local_credits: int
    peer_credits: int
    local_scaling_value_bytes: int
    credit_grant_threshold: int
    max_credits_per_grant: int
    credit_starved_packets: int
    padg_xmit_seq_num: int
    padg_timer_index: int
    padg_last_rcvd_seq_num: int
    padg_last_nonzero_seq_num: int
    padg_last_nonzero_rcvd_amount: int
    padg_timers_ms: dict[TimerIndex, int]
    packet_counts: dict[PacketType, PacketCounts]
    last_credit_packet_snapshot: dict[PacketType, dict[Direction, CreditPacket]]


class Neighbor(TypedDict, total=False):
    """Neighbor addresses and optional session details."""

    ipv6_global_address: str
    ipv4_address: str
    uptime: str
    output_packets: int
    input_packets: int
    session_metrics_received: bool
    metric_data: Metrics
    transport: str
    session_id: str
    interface_stats: dict[InterfaceName, InterfaceStats]
    pppoe_flow_control_stats: FlowControl
    padq_statistics: PacketCounts


class Vmi(TypedDict):
    """Reported count and neighbor entries keyed by IPv6 address."""

    neighbor_count: NotRequired[int]
    neighbors: dict[NeighborAddress, Neighbor]


class ShowVmiNeighborsDetailResult(TypedDict):
    """VMI neighbors and session details by local interface."""

    interfaces: dict[InterfaceName, Vmi]


_RANGES = (
    ("MDR", "mdr_bps", " bps", ""),
    ("CDR", "cdr_bps", " bps", ""),
    ("Latency", "latency_ms", "", r" \(ms\)"),
    ("Resource", "resource_percent", "%", ""),
    ("RLQ", "rlq", "", ""),
    ("Load", "load_percent", "%", ""),
)


def _measurement(unit: str) -> str:
    return rf"(?:(\d+){unit}|{PLACEHOLDER}(?:{unit})?)" if unit else NUMBER


def _metrics(lines: Lines, header: re.Match[str]) -> Metrics:
    fields: dict[str, object] = dict(
        number_fields(header, "total_received", "average_arrival_rate_ms")
    )
    rate_value = _measurement(" bps")
    if rate := lines.take(rf"CURRENT: MDR={rate_value}, CDR={rate_value}"):
        current = number_fields(rate, "mdr_bps", "cdr_bps")
        if latency := lines.take(
            rf"Lat={_measurement(' ms')}, Res={NUMBER}, RLQ={NUMBER}, load={NUMBER}"
        ):
            current.update(
                number_fields(latency, "latency_ms", "resource", "rlq", "load")
            )
        fields["current"] = current
    for label, key, unit, suffix in _RANGES:
        value = _measurement(unit)
        if row := lines.take(
            rf"{label}\s+Max={value}, Min={value}, Avg={value}{suffix}"
        ):
            fields[key] = number_fields(row, "max", "min", "avg")
    return cast(Metrics, fields)


def _queues(lines: Lines) -> dict[str, InterfaceStats]:
    entries: dict[str, InterfaceStats] = {}
    while row := lines.take(
        rf"(VMI Interface|V-Access intf|Physical intf)=({INTERFACE_NAME}),"
    ):
        name = canonical_interface_name(row[2], os=OS.CISCO_IOSXE)
        entry = InterfaceStats(role=row[1])
        if counts := lines.take(
            rf"Input qcount={NUMBER}, drops={NUMBER}, "
            rf"Output qcount={NUMBER}, drops={NUMBER}"
        ):
            values = number_fields(
                counts, "input_qcount", "input_drops", "output_qcount", "output_drops"
            )
            entry.update(cast(InterfaceStats, values))
        add(entries, name, entry, row[0])
    if not entries:
        raise ValueError(f"Missing interface stats: {lines.next_line}")
    return entries


_CREDITS = (
    (
        rf"Local Credits: {NUMBER}\s+Peer Credits: {NUMBER}\s+"
        rf"Local Scaling Value {_measurement(' bytes')}",
        ("local_credits", "peer_credits", "local_scaling_value_bytes"),
    ),
    (
        rf"Credit Grant Threshold: {NUMBER}\s+Max Credits per grant: {NUMBER}",
        ("credit_grant_threshold", "max_credits_per_grant"),
    ),
    (rf"Credit Starved Packets: {NUMBER}", ("credit_starved_packets",)),
    (
        rf"PADG xmit Seq Num: {NUMBER}\s+PADG Timer index: {NUMBER}",
        ("padg_xmit_seq_num", "padg_timer_index"),
    ),
    (rf"PADG last rcvd Seq Num: {NUMBER}", ("padg_last_rcvd_seq_num",)),
    (rf"PADG last nonzero Seq Num: {NUMBER}", ("padg_last_nonzero_seq_num",)),
    (rf"PADG last nonzero rcvd amount: {NUMBER}", ("padg_last_nonzero_rcvd_amount",)),
)
_COUNTS = rf"xmit: {NUMBER}\s+rcvd: {NUMBER}"


def _timers(row: re.Match[str]) -> dict[str, int]:
    timers: dict[str, int | None] = {}
    for token in re.split(r"\s+(?=\[)", row[1]):
        timer = re.fullmatch(rf"\[(\d+)\]-{NUMBER}", token)
        if not timer:
            raise ValueError(f"Invalid PADG timers: {row[0]}")
        add(timers, timer[1], int(timer[2]) if timer[2] else None, row[0])
    return {key: value for key, value in timers.items() if value is not None}


def _snapshot(lines: Lines) -> dict[str, dict[str, CreditPacket]]:
    packets: dict[str, dict[str, CreditPacket]] = {}
    while row := lines.take(
        rf"(.+?) (xmit|rcvd): (?:seq_num = {NUMBER}, )?fcn = {NUMBER}, bcn = {NUMBER}"
    ):
        values = {
            key: int(value)
            for key, value in zip(
                ("seq_num", "fcn", "bcn"), row.groups()[2:], strict=True
            )
            if value
        }
        add(packets.setdefault(row[1], {}), row[2], cast(CreditPacket, values), row[0])
    if not packets:
        raise ValueError(f"Missing credit packet snapshot: {lines.next_line}")
    return packets


def _flow_control(lines: Lines) -> FlowControl:
    counters: dict[str, int] = {}
    for pattern, keys in _CREDITS:
        if row := lines.take(pattern):
            counters.update(number_fields(row, *keys))
    flow = cast(FlowControl, counters)
    if row := lines.take(r"PADG Timers: \(ms\)\s+(.+)"):
        flow["padg_timers_ms"] = _timers(row)
    while row := lines.take(r"(.+?) " + _COUNTS):
        counts = PacketCounts()
        if row[2]:
            counts["xmit"] = int(row[2])
        if row[3]:
            counts["rcvd"] = int(row[3])
        add(flow.setdefault("packet_counts", {}), row[1], counts, row[0])
    if lines.take("Last credit packet snapshot"):
        flow["last_credit_packet_snapshot"] = _snapshot(lines)
    return flow


def _neighbor(lines: Lines) -> Neighbor:
    entry = Neighbor()
    if address := lines.value(rf"IPV6 Global Addr=({CELL})"):
        entry["ipv6_global_address"] = address
    if row := lines.take(r"IPV4 Address=([^,]+), Uptime=(.+)"):
        if not is_placeholder(row[1]):
            entry["ipv4_address"] = row[1]
        if not is_placeholder(row[2]):
            entry["uptime"] = row[2]
    if row := lines.take(rf"Output pkts={NUMBER}, Input pkts={NUMBER}"):
        entry.update(
            cast(Neighbor, number_fields(row, "output_packets", "input_packets"))
        )
    if row := lines.take(
        rf"METRIC DATA: Total rcvd={NUMBER}, Avg arrival rate \(ms\)={NUMBER}"
    ):
        entry["metric_data"] = _metrics(lines, row)
    elif lines.take(r"No Session Metrics have been received for this neighbor\."):
        entry["session_metrics_received"] = False
    _session(lines, entry)
    return entry


def _session(lines: Lines, entry: Neighbor) -> None:
    if row := lines.take(r"Transport (.+?), Session ID=(.+)"):
        if not is_placeholder(row[1]):
            entry["transport"] = row[1]
        if not is_placeholder(row[2]):
            entry["session_id"] = row[2]
    if lines.take("INTERFACE STATS:"):
        entry["interface_stats"] = _queues(lines)
    if lines.take("PPPoE Flow Control Stats"):
        entry["pppoe_flow_control_stats"] = _flow_control(lines)
    if lines.take("=+ PADQ Statistics =+"):
        counts = lines.expect("PADQ " + _COUNTS)
        entry["padq_statistics"] = cast(
            PacketCounts, number_fields(counts, "xmit", "rcvd")
        )


@register(OS.CISCO_IOSXE, "show vmi neighbors detail")
class ShowVmiNeighborsDetailParser(
    BaseParser[ShowVmiNeighborsDetailResult, "ShowVmiNeighborsDetailResultWithNulls"]
):
    """Parser for 'show vmi neighbors detail' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.CONNECTIVITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVmiNeighborsDetailResult:
        """Associate each neighbor with its printed VMI heading."""
        lines = Lines(output, "show vmi neighbors detail")
        interfaces: dict[str, Vmi] = {}
        while lines.rows:
            header = lines.expect(rf"{NUMBER}\s+({INTERFACE_NAME}) Neighbors")
            name = canonical_interface_name(header[2], os=OS.CISCO_IOSXE)
            vmi = Vmi(neighbors={})
            if header[1]:
                vmi["neighbor_count"] = int(header[1])
            add(interfaces, name, vmi, header[0])
            while row := lines.take(rf"({INTERFACE_NAME})\s+IPV6 Address=(\S+)"):
                if canonical_interface_name(row[1], os=OS.CISCO_IOSXE) != name:
                    raise ValueError(f"Unexpected VMI: {row[0]}")
                add(vmi["neighbors"], row[2], _neighbor(lines), row[0])
            if vmi.get("neighbor_count") and not vmi["neighbors"]:
                raise ValueError(f"Missing VMI neighbors: {lines.next_line}")
        if not interfaces:
            raise ValueError("Missing VMI heading")
        return {"interfaces": interfaces}
