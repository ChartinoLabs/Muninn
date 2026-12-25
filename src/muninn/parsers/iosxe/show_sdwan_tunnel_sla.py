"""Parser for 'show sdwan tunnel sla' on IOS-XE."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, SourceAddress
from muninn.tags import ParserTag

from ._sdwan import (
    DestinationAddress,
    DestinationPort,
    Protocol,
    SlaIndex,
    SourcePort,
    insert,
    read_cells,
    read_heading,
    read_properties,
    read_row,
    read_rows,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_tunnel_sla import (
        ShowSdwanTunnelSlaResultWithNulls,
    )


SystemIp = Annotated[str, SchemaDoc("Remote system IP address.")]


class TunnelSla(TypedDict):
    """Transport colors, measured performance, and matching classes."""

    remote_system_ip: NotRequired[str]
    local_color: NotRequired[str]
    remote_color: NotRequired[str]
    mean_loss: NotRequired[float]
    mean_latency: NotRequired[int]
    mean_jitter: NotRequired[int]
    sla_class_index: NotRequired[list[int]]
    sla_class_name: NotRequired[list[str]]
    fallback_sla_class_index: NotRequired[list[int]]


class SlaClass(TypedDict):
    """Thresholds and tunnel measurements for a single SLA class."""

    sla_name: NotRequired[str]
    sla_loss: NotRequired[int]
    sla_latency: NotRequired[int]
    sla_jitter: NotRequired[int]
    tunnels: NotRequired[
        dict[
            SourceAddress,
            dict[
                DestinationAddress,
                dict[Protocol, dict[SourcePort, dict[DestinationPort, TunnelSla]]],
            ],
        ]
    ]


class SystemTunnel(TypedDict):
    """Class membership in the shorter remote system table."""

    number: int
    local_color: NotRequired[str]
    remote_color: NotRequired[str]
    sla_class_name: NotRequired[list[str]]


class RemoteSystem(TypedDict):
    """Printed tunnel count and numbered tunnels for one system."""

    tunnel_count: NotRequired[int]
    tunnels: dict[SourceAddress, dict[DestinationAddress, dict[Protocol, SystemTunnel]]]


class ShowSdwanTunnelSlaResult(TypedDict):
    """SLA classes or tunnels grouped by remote system IP."""

    sla_classes: NotRequired[dict[SlaIndex, SlaClass]]
    system_ips: NotRequired[dict[SystemIp, RemoteSystem]]


_ENDPOINTS = rf"(\S+)\s+({IPV4_ADDRESS})\s+({IPV4_ADDRESS})\s+"
_SYSTEM_ROW = rf"(\d+)\s+{_ENDPOINTS}(?P<cells>.+)"
_CLASS_ROW = rf"{_ENDPOINTS}(\d+)\s+(\d+)\s+(?P<cells>.+)"
_SYSTEM_FIELDS = {
    "local-color": "token",
    "remote-color": "token",
    "sla-class-name": "csv",
}
_THRESHOLDS = {
    "sla-name": "token",
    "sla-loss": "number",
    "sla-latency": "number",
    "sla-jitter": "number",
}
_MEASUREMENTS = {
    "remote-system-ip": "ip",
    "local-color": "token",
    "remote-color": "token",
    "mean-loss": "decimal",
    "mean-latency": "number",
    "mean-jitter": "number",
    "sla-class-index": "indices",
    "sla-class-name": "csv",
}


def _tunnel_row(rows: deque[str], pattern: str) -> re.Match[str]:
    while len(rows) > 1 and rows[0].endswith(","):
        line = rows.popleft()
        rows[0] = line + " " + rows[0]
    return read_row(rows, pattern)


def _system(rows: deque[str]) -> RemoteSystem:
    system = cast(RemoteSystem, read_properties(rows, {"tunnel-count": "number"}))
    system["tunnels"] = {}
    heading = read_heading(
        rows, "# PROTO SRC IP DST IP LOCAL COLOR REMOTE COLOR SLA CLASS NAME"
    )
    while rows and not rows[0].startswith("tunnel system-ips "):
        row = _tunnel_row(rows, _SYSTEM_ROW)
        number, protocol, src, dst, _ = row.groups()
        entry = cast(SystemTunnel, read_cells(row, heading, _SYSTEM_FIELDS))
        entry["number"] = int(number)
        protocols = system["tunnels"].setdefault(src, {}).setdefault(dst, {})
        insert(protocols, protocol, entry, row[0])
    return system


def _sla_class(rows: deque[str]) -> SlaClass:
    sla = cast(SlaClass, read_properties(rows, _THRESHOLDS))
    if not rows or rows[0].startswith("tunnel sla-class "):
        return sla
    formats = _MEASUREMENTS.copy()
    if rows[0] == "FALLBACK":
        formats["fallback-sla-class-index"] = "indices"
        heading = read_heading(
            rows,
            "FALLBACK",
            "SLA SLA",
            "SRC DST REMOTE T REMOTE MEAN MEAN MEAN CLASS CLASS",
            "PROTO SRC IP DST IP PORT PORT SYSTEM IP T LOCAL COLOR COLOR LOSS LATENCY "
            "JITTER INDEX SLA CLASS NAME INDEX",
        )
    else:
        heading = read_heading(
            rows,
            "SRC DST REMOTE T LOCAL T REMOTE MEAN MEAN MEAN SLA CLASS",
            "PROTO SRC IP DST IP PORT PORT SYSTEM IP COLOR COLOR LOSS LATENCY "
            "JITTER INDEX SLA CLASS NAME",
        )
    sla["tunnels"] = {}
    while rows and not rows[0].startswith("tunnel sla-class "):
        row = _tunnel_row(rows, _CLASS_ROW)
        protocol, src, dst, sport, dport, _ = row.groups()
        protocols = sla["tunnels"].setdefault(src, {}).setdefault(dst, {})
        ports = protocols.setdefault(protocol, {}).setdefault(sport, {})
        entry = cast(TunnelSla, read_cells(row, heading, formats))
        insert(ports, dport, entry, row[0])
    return sla


@register(
    OS.CISCO_IOSXE,
    r"show sdwan tunnel sla index (?P<index>\d+)",
    doc_template="show sdwan tunnel sla index <index>",
)
@register(
    OS.CISCO_IOSXE,
    r"show sdwan tunnel sla name (?P<name>[^|\s]+)",
    doc_template="show sdwan tunnel sla name <name>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show sdwan tunnel remote-system-ip (?P<system_ip>{IPV4_ADDRESS}) sla",
    doc_template="show sdwan tunnel remote-system-ip <system-ip> sla",
)
@register(OS.CISCO_IOSXE, "show sdwan tunnel sla")
class ShowSdwanTunnelSlaParser(
    BaseParser[ShowSdwanTunnelSlaResult, "ShowSdwanTunnelSlaResultWithNulls"]
):
    """Read tunnel sla output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanTunnelSlaResult:
        """Parse tunnel sla records."""
        rows = read_rows(
            output,
            r"sdwan tunnel (?:sla(?: (?:index|name) \S+)?|remote-system-ip \S+ sla)",
        )
        result = ShowSdwanTunnelSlaResult()
        while rows:
            if rows[0].startswith("tunnel system-ips "):
                row = read_row(rows, rf"tunnel system-ips\s+({IPV4_ADDRESS})")
                insert(
                    result.setdefault("system_ips", {}), row[1], _system(rows), row[0]
                )
            else:
                row = read_row(rows, r"tunnel sla-class\s+(\d+)")
                insert(
                    result.setdefault("sla_classes", {}),
                    row[1],
                    _sla_class(rows),
                    row[0],
                )
        if not result:
            raise ValueError("No tunnel SLA records found")
        return result
