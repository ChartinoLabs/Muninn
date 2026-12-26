"""Parse IOS-XE flow cache filters with IP VPN records or CTS tables."""

import re
from ipaddress import ip_address
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT, IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, SourceAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._command_output import command_body
from ._fields import CELL, add, counter_value, is_placeholder, read_fields
from .show_flow_monitor_cache import (
    _KEYS,
    _RECORD,
    CacheSummary,
    DestinationIPv4,
    DestinationPort,
    ProtocolNumber,
    SourcePort,
    _summary,
    _table_cells,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_flow_monitor_cache_filter import (
        ShowFlowMonitorCacheFilterResultWithNulls,
    )

VpnId = Annotated[str, SchemaDoc("IP VPN ID.")]
DestinationAddress = Annotated[str, SchemaDoc("Destination IP address.")]
SourceTag = Annotated[str, SchemaDoc("CTS source group tag.")]
DestinationTag = Annotated[str, SchemaDoc("CTS destination group tag.")]


class VpnFlow(TypedDict, total=False):
    """Forwarding, drop, and application details in an IP VPN record."""

    long_bytes: int
    long_packets: int
    timestamp_abs_first: str
    timestamp_abs_last: str
    tcp_flags: str
    interface_input: str
    interface_output: str
    flow_end_reason: str
    connection_initiator: str
    overlay_session_id_input: int
    overlay_session_id_output: int
    connection_id_long: str
    drop_cause_id: int
    long_bytes_drop: int
    sdwan_sla_not_met: int
    sdwan_preferred_color_not_met: int
    sdwan_queue_id: int
    long_packets_drop: int
    ip_tos: str
    ip_dscp: str
    ip_dscp_output: str
    application_name: str


VpnPorts = dict[SourcePort, dict[DestinationPort, dict[ProtocolNumber, VpnFlow]]]


class CtsFlow(TypedDict, total=False):
    """IP fields and packet count for a CTS group pair."""

    ip_version: int
    ip_ttl: int
    long_packets: int


CtsGroups = dict[SourceTag, dict[DestinationTag, dict[ProtocolNumber, CtsFlow]]]
CtsFlows = dict[SourceAddress, dict[DestinationAddress, dict[InterfaceName, CtsGroups]]]


class ShowFlowMonitorCacheFilterResult(CacheSummary):
    """Cache counters and flows keyed by the identifiers in each layout."""

    flows_not_added: NotRequired[int]
    matched_flows: NotRequired[int]
    vpn_flows: NotRequired[
        dict[VpnId, dict[SourceAddress, dict[DestinationIPv4, VpnPorts]]]
    ]
    cts_input_flows: NotRequired[CtsFlows]
    cts_output_flows: NotRequired[CtsFlows]


_CTS_COLUMNS = (
    "FLOW CTS SRC GROUP TAG FLOW CTS DST GROUP TAG IP VERSION IP PROT IP TTL pkts long"
)
_CTS_HEADERS = {
    "IPV4 SRC ADDR IPV4 DST ADDR INTF OUTPUT " + _CTS_COLUMNS: "output",
    "IPV6 SRC ADDR IPV6 DST ADDR INTF INPUT " + _CTS_COLUMNS: "input",
}


def _cts_row(flows: CtsFlows, line: str, columns: list[re.Match[str]]) -> None:
    starts = [column.start() for column in columns]
    # An overflowing address or interface shifts all the right-aligned counters.
    # Anchor them at the end of the first group tag, even with a blank TTL.
    tokens = list(re.finditer(CELL, line))
    if 4 <= len(tokens) < len(columns) and any(
        tokens[i].end() > columns[i].end() for i in range(3)
    ):
        shift = tokens[3].end() - columns[3].end()
        starts = [token.start() for token in tokens[:4]] + [
            start + shift for start in starts[4:]
        ]
    cells = _table_cells(line, starts, 9)
    src, dst, interface, source_tag, dest_tag, version, protocol, ttl, packets = cells
    try:
        ip_address(src)
        ip_address(dst)
    except ValueError as exc:
        raise ValueError(f"Invalid CTS address: {line}") from exc
    if is_placeholder(interface) or not all(
        key.isdecimal() for key in (source_tag, dest_tag, protocol)
    ):
        raise ValueError(f"Invalid CTS flow key: {line}")
    name = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
    groups = flows.setdefault(src, {}).setdefault(dst, {}).setdefault(name, {})
    protocols = groups.setdefault(source_tag, {}).setdefault(dest_tag, {})
    fields = {"ip_version": version, "ip_ttl": ttl, "long_packets": packets}
    entry = {
        k: n for k, v in fields.items() if (n := counter_value(v, line)) is not None
    }
    add(protocols, protocol, cast(CtsFlow, entry), line)


_VPN_FIELDS = {
    **{
        label: key
        for label, key in _RECORD.items()
        if label in _KEYS
        or key
        in {
            "tcp_flags",
            "interface_input",
            "interface_output",
            "long_bytes",
            "long_packets",
            "timestamp_abs_first",
            "timestamp_abs_last",
            "ip_tos",
        }
    },
    "IP VPN ID": "vpn",
    "FLOW END REASON": "flow_end_reason",
    "CONNECTION INITIATOR": "connection_initiator",
    "INTERFACE OVERLAY SESSION ID INPUT": "overlay_session_id_input",
    "INTERFACE OVERLAY SESSION ID OUTPUT": "overlay_session_id_output",
    "CONNECTION CONNECTION ID LONG": "connection_id_long",
    "DROP CAUSE ID": "drop_cause_id",
    "COUNTER BYTES DROP LONG": "long_bytes_drop",
    "SDWAN SLA NOT MET": "sdwan_sla_not_met",
    "SDWAN PREFERRED COLOR NOT MET": "sdwan_preferred_color_not_met",
    "SDWAN QUEUE ID": "sdwan_queue_id",
    "COUNTER PACKETS DROP LONG": "long_packets_drop",
    "IP DSCP": "ip_dscp",
    "IP DSCP OUTPUT": "ip_dscp_output",
    "APPLICATION NAME": "application_name",
}
_VPN_COUNTERS = {
    "long_bytes",
    "long_packets",
    "overlay_session_id_input",
    "overlay_session_id_output",
    "drop_cause_id",
    "long_bytes_drop",
    "sdwan_sla_not_met",
    "sdwan_preferred_color_not_met",
    "sdwan_queue_id",
    "long_packets_drop",
}


def _vpn_record(result: ShowFlowMonitorCacheFilterResult, lines: list[str]) -> None:
    fields = read_fields(lines, _VPN_FIELDS, _VPN_COUNTERS, strict=True)
    src, dst, sport, dport, protocol, vpn = (
        str(fields.pop(key, ""))
        for key in ("src", "dst", "sport", "dport", "protocol", "vpn")
    )
    if not all(IPV4_ADDRESS_RE.fullmatch(ip) for ip in (src, dst)) or not all(
        v.isdecimal() for v in (sport, dport, protocol, vpn)
    ):
        raise ValueError(f"Invalid VPN flow key: {lines}")
    for key in ("interface_input", "interface_output"):
        if key in fields:
            fields[key] = canonical_interface_name(str(fields[key]), os=OS.CISCO_IOSXE)
    flows = result.setdefault("vpn_flows", {}).setdefault(vpn, {})
    ports = flows.setdefault(src, {}).setdefault(dst, {})
    protocols = ports.setdefault(sport, {}).setdefault(dport, {})
    add(protocols, protocol, cast(VpnFlow, fields), str(lines))


def _vpn_flows(lines: list[str], result: ShowFlowMonitorCacheFilterResult) -> None:
    record: list[str] = []
    for index, line in enumerate(lines):
        if match := re.fullmatch(rf"Matched ({CELL}) flows", line):
            if index + 1 < len(lines):
                raise ValueError(
                    f"Unexpected row after matched total: {lines[index + 1]}"
                )
            if (count := counter_value(match[1], line)) is not None:
                result["matched_flows"] = count
            break
        label, sep, value = line.partition(":")
        if label.strip().upper() == "IPV4 SOURCE ADDRESS" and record:
            _vpn_record(result, record)
            record = []
        if not sep or label.strip().upper() not in _VPN_FIELDS:
            raise ValueError(f"Invalid VPN record: {line}")
        record.append(label.upper() + sep + value)
    _vpn_record(result, record)


def _filtered_flows(lines: list[str]) -> ShowFlowMonitorCacheFilterResult:
    rows = [line for line in lines if line]
    start = next(
        (i for i, line in enumerate(rows) if line.startswith(("IPV4 ", "IPV6 "))),
        len(rows),
    )
    header = []
    extra = []
    for line in rows[:start]:
        if line.startswith("Flows not added:"):
            extra.append(line)
        else:
            header.append(line)
    result = cast(ShowFlowMonitorCacheFilterResult, _summary(header, strict=True))
    if len(extra) > 1:
        raise ValueError(f"Duplicate cache counter: {extra[1]}")
    if (
        extra
        and (count := counter_value(extra[0].partition(":")[2].strip(), extra[0]))
        is not None
    ):
        result["flows_not_added"] = count
    if start == len(rows):
        raise ValueError(f"Missing filtered cache records: {rows[-1:]}")
    if rows[start].startswith("IPV4 SOURCE ADDRESS:"):
        _vpn_flows(rows[start:], result)
        return result
    direction = _CTS_HEADERS.get(" ".join(rows[start].split()))
    if (
        not direction
        or len(rows) < start + 3
        or not re.fullmatch(r"=+(?:\s+=+){8}", rows[start + 1])
    ):
        raise ValueError(f"Invalid CTS table: {rows[start : start + 2]}")
    columns = list(re.finditer("=+", rows[start + 1]))
    flows: CtsFlows = {}
    for line in rows[start + 2 :]:
        _cts_row(flows, line, columns)
    if direction == "input":
        result["cts_input_flows"] = flows
    else:
        result["cts_output_flows"] = flows
    return result


@register(
    OS.CISCO_IOSXE,
    r"show flow monitor (?P<name>\S+) cache filter interface "
    r"(?P<direction>input|output) "
    rf"(?P<interface>{INTERFACE_ARGUMENT}) ipv4 (?P<endpoint>source|destination) "
    r"address (?P<address>\S+)",
    doc_template="show flow monitor <name> cache filter interface <direction> "
    "<interface> ipv4 <endpoint> address <address>",
)
@register(
    OS.CISCO_IOSXE,
    r"show flow monitor (?P<name>\S+) cache filter (?P<source_family>ipv[46]) "
    r"source address (?P<source>\S+) (?P<destination_family>ipv[46]) "
    r"destination address (?P<destination>\S+) format table",
    doc_template="show flow monitor <name> cache filter <source-family> source address "
    "<source> <destination-family> destination address <destination> format table",
)
class ShowFlowMonitorCacheFilterParser(
    BaseParser[
        ShowFlowMonitorCacheFilterResult, "ShowFlowMonitorCacheFilterResultWithNulls"
    ]
):
    """Parse VPN and CTS cache filters without changing unfiltered cache handling."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowFlowMonitorCacheFilterResult:
        """Read the cache summary and the matching flows."""
        body = command_body(output, r"show flow monitor \S+ cache filter [^|]+")
        return _filtered_flows([line.strip() for line in body.splitlines()])
