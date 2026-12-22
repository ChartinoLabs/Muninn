"""Parse IOS-XE show flow monitor <name> cache output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_flow_monitor_cache import (
        ShowFlowMonitorCacheResultWithNulls,
    )

SourcePort = Annotated[str, SchemaDoc("Source port number.")]
DestinationPort = Annotated[str, SchemaDoc("Destination port number.")]
ProtocolNumber = Annotated[str, SchemaDoc("IP protocol number.")]
SourceIPv4 = Annotated[str, SchemaDoc("Source IPv4 address.")]
DestinationIPv4 = Annotated[str, SchemaDoc("Destination IPv4 address.")]


class Flow(TypedDict):
    """Counters and forwarding details for a flow."""

    vlan_input: NotRequired[int]
    direction: NotRequired[str]
    vnid: NotRequired[int]
    vtep_input: NotRequired[str]
    vtep_output: NotRequired[str]
    next_hop: NotRequired[str]
    source_mask: NotRequired[str]
    destination_mask: NotRequired[str]
    tcp_flags: NotRequired[str]
    long_bytes: NotRequired[int]
    long_packets: NotRequired[int]
    timestamp_abs_first: NotRequired[str]
    timestamp_abs_last: NotRequired[str]
    udp_destination_port: NotRequired[int]
    interface_input: NotRequired[str]
    interface_output: NotRequired[str]
    bytes: NotRequired[int]
    packets: NotRequired[int]
    timestamp_first: NotRequired[str]
    timestamp_last: NotRequired[str]
    ip_tos: NotRequired[str]
    ip_version: NotRequired[int]
    firewall_event: NotRequired[int]
    mac_source_input: NotRequired[str]
    mac_destination_output: NotRequired[str]


# Source address, destination address, source port, destination port, protocol.
PortPairs = dict[SourcePort, dict[DestinationPort, dict[ProtocolNumber, Flow]]]


class ShowFlowMonitorCacheResult(TypedDict):
    """Cache counters and IPv4 flows."""

    cache_type: str
    cache_size: NotRequired[int]
    current_entries: NotRequired[int]
    high_watermark: NotRequired[int]
    flows_added: NotRequired[int]
    flows_aged: NotRequired[int]
    active_timeout_seconds: NotRequired[int]
    active_timeout_flows: NotRequired[int]
    inactive_timeout_seconds: NotRequired[int]
    inactive_timeout_flows: NotRequired[int]
    update_interval_seconds: NotRequired[int]
    updates_sent: NotRequired[int]
    flows: NotRequired[dict[SourceIPv4, dict[DestinationIPv4, PortPairs]]]


_HEADER = {
    "Cache type": "cache_type",
    "Cache size": "cache_size",
    "Current entries": "current_entries",
    "High Watermark": "high_watermark",
    "Flows added": "flows_added",
    "Flows aged": "flows_aged",
}
_KEYS = {
    "IPV4 SOURCE ADDRESS": "src",
    "IPV4 DESTINATION ADDRESS": "dst",
    "TRNS SOURCE PORT": "sport",
    "TRNS DESTINATION PORT": "dport",
    "IP PROTOCOL": "protocol",
}
_RECORD = {
    **_KEYS,
    "DATALINK VLAN INPUT": "vlan_input",
    "FLOW DIRECTION": "direction",
    "VXLAN VXLAN VNID": "vnid",
    "VXLAN VXLAN VTEP INPUT": "vtep_input",
    "VXLAN VXLAN VTEP OUTPUT": "vtep_output",
    "IPV4 NEXT HOP ADDRESS": "next_hop",
    "IPV4 SOURCE MASK": "source_mask",
    "IPV4 DESTINATION MASK": "destination_mask",
    "TCP FLAGS": "tcp_flags",
    "COUNTER BYTES LONG": "long_bytes",
    "COUNTER PACKETS LONG": "long_packets",
    "TIMESTAMP ABS FIRST": "timestamp_abs_first",
    "TIMESTAMP ABS LAST": "timestamp_abs_last",
    "UDP DESTINATION PORT": "udp_destination_port",
    "INTERFACE INPUT": "interface_input",
    "INTERFACE OUTPUT": "interface_output",
    "COUNTER BYTES": "bytes",
    "COUNTER PACKETS": "packets",
    "TIMESTAMP FIRST": "timestamp_first",
    "TIMESTAMP LAST": "timestamp_last",
    "IP TOS": "ip_tos",
    "IP VERSION": "ip_version",
    "FW FW EVENT": "firewall_event",
    "DATALINK MAC SOURCE ADDRESS INPUT": "mac_source_input",
    "DATALINK MAC DESTINATION ADDRESS OUTPUT": "mac_destination_output",
}
_TIMEOUT = re.compile(
    r"(?:- )?(Active timeout|Inactive timeout|Updates sent)\s+\(\s*(\d+) secs\)\s+(\d+)"
)


def _store(result: ShowFlowMonitorCacheResult, keys: list[str], flow: Flow) -> None:
    src, dst, sport, dport, protocol = keys
    if not all(IPV4_ADDRESS_RE.fullmatch(ip) for ip in (src, dst)) or not all(
        v.isdecimal() for v in (sport, dport, protocol)
    ):
        raise ValueError(f"Invalid flow key {keys}")
    ports = result.setdefault("flows", {}).setdefault(src, {}).setdefault(dst, {})
    protocols = ports.setdefault(sport, {}).setdefault(dport, {})
    if protocol in protocols:
        raise ValueError(f"Duplicate flow {keys}")
    protocols[protocol] = flow


def _record(result: ShowFlowMonitorCacheResult, lines: list[str]) -> None:
    fields = read_fields(
        lines,
        _RECORD,
        {
            "ip_version",
            "firewall_event",
            "vlan_input",
            "vnid",
            "long_bytes",
            "long_packets",
            "udp_destination_port",
            "bytes",
            "packets",
        },
    )
    try:
        keys = [
            str(fields.pop(k)) for k in ("src", "dst", "sport", "dport", "protocol")
        ]
    except KeyError as exc:
        raise ValueError(f"Incomplete flow: {exc}") from exc
    for key in ("interface_input", "interface_output"):
        if key in fields:
            fields[key] = canonical_interface_name(str(fields[key]), os=OS.CISCO_IOSXE)
    _store(result, keys, cast(Flow, fields))


def _flows(lines: list[str], result: ShowFlowMonitorCacheResult) -> None:
    record: list[str] = []
    table = False
    for raw in lines:
        line = raw.strip()
        if line.startswith("IPV4 SRC ADDR"):
            table = True
            result.setdefault("flows", {})
        elif not line and record:
            _record(result, record)
            record = []
        elif line.partition(":")[0].upper() in _RECORD:
            label, sep, value = line.partition(":")
            record.append(label.upper() + sep + value)
        elif table and re.match(r"\d+\.\d+\.\d+\.|\S+\s+\d+\.\d+\.\d+\.", line):
            _store(result, line.split(), Flow())
    if record:
        _record(result, record)


@register(OS.CISCO_IOSXE, r"show flow monitor (?P<name>\S+) cache")
class ShowFlowMonitorCacheParser(
    BaseParser[ShowFlowMonitorCacheResult, "ShowFlowMonitorCacheResultWithNulls"]
):
    """Parse flow monitor cache data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowFlowMonitorCacheResult:
        """Extract the reported values."""
        lines = output.splitlines()
        fields = read_fields(lines, _HEADER, set(_HEADER.values()) - {"cache_type"})
        for raw in lines:
            line = raw.strip()
            if match := _TIMEOUT.fullmatch(line):
                label, seconds, count = match.groups()
                key = label.lower().replace(" ", "_")
                if key in fields or key + "_seconds" in fields:
                    raise ValueError(f"Repeated cache counter: {label}")
                if label == "Updates sent":
                    fields["update_interval_seconds"] = int(seconds)
                    fields["updates_sent"] = int(count)
                else:
                    fields[key + "_seconds"] = int(seconds)
                    fields[key + "_flows"] = int(count)
            elif line.startswith(
                ("- Active timeout", "- Inactive timeout", "Updates sent")
            ):
                raise ValueError(f"Invalid cache counter: {line}")
        result = cast(ShowFlowMonitorCacheResult, fields)
        if result.get("current_entries") == 0:
            result["flows"] = {}
        _flows(lines, result)
        if "cache_type" not in result:
            raise ValueError("Missing flow cache header")
        return result
