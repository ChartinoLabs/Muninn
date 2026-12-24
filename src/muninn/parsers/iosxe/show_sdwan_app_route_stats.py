"""Parser for 'show sdwan app-route stats' on IOS-XE."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, SourceAddress
from muninn.tags import ParserTag

from ._sdwan import read_field, read_number, read_properties, read_row, read_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_app_route_stats import (
        ShowSdwanAppRouteStatsResultWithNulls,
    )

DestinationAddress = Annotated[str, SchemaDoc("Destination IP address.")]
Protocol = Annotated[str, SchemaDoc("Tunnel protocol.")]
SourcePort = Annotated[str, SchemaDoc("Tunnel source port.")]
DestinationPort = Annotated[str, SchemaDoc("Tunnel destination port.")]
LocalColor = Annotated[str, SchemaDoc("Local transport color.")]
RemoteColor = Annotated[str, SchemaDoc("Remote transport color.")]
IntervalId = Annotated[str, SchemaDoc("Measurement interval number.")]


class Interval(TypedDict):
    """Packet and performance statistics for one interval."""

    total_packets: int
    loss: int
    average_latency: int
    average_jitter: int
    tx_data_pkts: int
    rx_data_pkts: int
    ipv6_tx_data_pkts: int
    ipv6_rx_data_pkts: int


class AppRouteStats(TypedDict):
    """Tunnel averages and measurements."""

    remote_system_ip: NotRequired[str]
    sla_class_index: NotRequired[list[int]]
    fallback_sla_class_index: NotRequired[list[int]]
    enhanced_app_route: NotRequired[str]
    sla_dampening_index: NotRequired[str]
    app_probe_class_list: NotRequired[list[str]]
    mean_loss: NotRequired[float]
    mean_latency: NotRequired[int]
    mean_jitter: NotRequired[int]
    intervals: NotRequired[dict[IntervalId, Interval]]


class Tunnel(TypedDict):
    """A tunnel header can be present without path measurements."""

    paths: NotRequired[dict[LocalColor, dict[RemoteColor, AppRouteStats]]]


class ShowSdwanAppRouteStatsResult(TypedDict):
    """Tunnels keyed by addresses, protocol, and ports, with paths by color."""

    tunnels: dict[
        SourceAddress,
        dict[
            DestinationAddress,
            dict[Protocol, dict[SourcePort, dict[DestinationPort, Tunnel]]],
        ],
    ]


_MEASUREMENTS = {
    "sla-class-index": "indices",
    "fallback-sla-class-index": "indices",
    "enhanced-app-route": "text",
    "sla-dampening-index": "text",
    "app-probe-class-list": "csv",
    "mean-loss": "decimal",
    "mean-latency": "number",
    "mean-jitter": "number",
}

_HEADER = (
    rf"app-route statistics\s+({IPV4_ADDRESS})\s+({IPV4_ADDRESS})"
    r"\s+(\S+)\s+(\d+)\s+(\d+)"
)


def _intervals(rows: deque[str]) -> dict[str, Interval]:
    intervals: dict[str, Interval] = {}
    while rows and not rows[0].startswith("app-route statistics "):
        header = read_row(rows, r"interval\s+(\d+)")
        if header[1] in intervals:
            msg = f"Duplicate interval: {header[0]}"
            raise ValueError(msg)
        intervals[header[1]] = Interval(
            total_packets=read_number(rows, "total-packets"),
            loss=read_number(rows, "loss"),
            average_latency=read_number(rows, "average-latency"),
            average_jitter=read_number(rows, "average-jitter"),
            tx_data_pkts=read_number(rows, "tx-data-pkts"),
            rx_data_pkts=read_number(rows, "rx-data-pkts"),
            ipv6_tx_data_pkts=read_number(rows, "ipv6-tx-data-pkts"),
            ipv6_rx_data_pkts=read_number(rows, "ipv6-rx-data-pkts"),
        )
    return intervals


def _add_tunnel(result: ShowSdwanAppRouteStatsResult, rows: deque[str]) -> None:
    header = read_row(rows, _HEADER)
    source, dest, protocol, source_port, dest_port = header.groups()
    destinations = result["tunnels"].setdefault(source, {})
    protocols = destinations.setdefault(dest, {})
    ports = protocols.setdefault(protocol, {}).setdefault(source_port, {})
    if not rows or rows[0].startswith("app-route statistics "):
        if dest_port in ports:
            msg = f"Duplicate tunnel: {header[0]}"
            raise ValueError(msg)
        ports[dest_port] = Tunnel()
        return
    tunnel = ports.setdefault(dest_port, Tunnel())
    system_ip = read_properties(rows, {"remote-system-ip": "ip"})
    local = read_field(rows, "local-color")
    remote = read_field(rows, "remote-color")
    colors = tunnel.setdefault("paths", {}).setdefault(local, {})
    if remote in colors:
        msg = f"Duplicate tunnel: {header[0]} {local} {remote}"
        raise ValueError(msg)
    stats = cast(AppRouteStats, system_ip | read_properties(rows, _MEASUREMENTS))
    if intervals := _intervals(rows):
        stats["intervals"] = intervals
    colors[remote] = stats


@register(
    OS.CISCO_IOSXE, r"show sdwan app-route stats local-color (?P<local_color>\S+)"
)
@register(
    OS.CISCO_IOSXE, r"show sdwan app-route stats remote-color (?P<remote_color>\S+)"
)
@register(
    OS.CISCO_IOSXE,
    r"show sdwan app-route stats remote-system-ip "
    rf"(?P<remote_system_ip>{IPV4_ADDRESS})",
)
@register(OS.CISCO_IOSXE, "show sdwan app-route stats")
class ShowSdwanAppRouteStatsParser(
    BaseParser[ShowSdwanAppRouteStatsResult, "ShowSdwanAppRouteStatsResultWithNulls"]
):
    """Read app-route statistics with or without a color or system IP filter."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanAppRouteStatsResult:
        """Parse app route stats records."""
        rows = read_rows(output)
        if rows and re.fullmatch(
            r"show sdwan app-route stats"
            r"(?: (?:local-color|remote-color|remote-system-ip) \S+)?",
            rows[0],
        ):
            rows.popleft()
        result = ShowSdwanAppRouteStatsResult(tunnels={})
        while rows:
            _add_tunnel(result, rows)
        if not result["tunnels"]:
            raise ValueError("No app-route statistics found")
        return result
