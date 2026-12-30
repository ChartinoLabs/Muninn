"""Parse IOS-XE flow monitor statistics, cache tables, and cache records."""

import re
from ipaddress import IPv6Address
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS_RE, MAC_ADDRESS_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, SourceAddress, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._command_output import command_body
from ._fields import (
    CELL,
    CpuLoad,
    add,
    counter_value,
    cpu_load,
    is_placeholder,
    read_fields,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_flow_monitor_cache import (
        ShowFlowMonitorCacheResultWithNulls,
    )

SourcePort = Annotated[str, SchemaDoc("Source port number.")]
DestinationPort = Annotated[str, SchemaDoc("Destination port number.")]
ProtocolNumber = Annotated[str, SchemaDoc("IP protocol number.")]
DestinationIPv4 = Annotated[str, SchemaDoc("Destination IPv4 address.")]
MacAddress = Annotated[str, SchemaDoc("Input MAC address.")]
IpTos = Annotated[str, SchemaDoc("IP type of service.")]
InitiatorAddress = Annotated[str, SchemaDoc("Connection initiator IPv4 address.")]
ResponderAddress = Annotated[str, SchemaDoc("Connection responder IPv4 address.")]
InitiatorPort = Annotated[str, SchemaDoc("Connection initiator port.")]
ResponderPort = Annotated[str, SchemaDoc("Connection responder port.")]
DestinationIPv6 = Annotated[str, SchemaDoc("Destination IPv6 address.")]
TcpFlags = Annotated[str, SchemaDoc("TCP flags in hexadecimal.")]
MplsLabel = Annotated[str, SchemaDoc("First MPLS label with its printed suffix.")]


class TableCounters(TypedDict):
    """Collected counters and timestamps in a cache table."""

    long_bytes: NotRequired[int]
    long_packets: NotRequired[int]
    timestamp_abs_first: NotRequired[str]
    timestamp_abs_last: NotRequired[str]
    layer2_long_bytes: NotRequired[int]


class ConnectionFlow(TableCounters, total=False):
    """Connection statistics keyed by initiator, responder, ports and protocol."""

    source_port: int
    destination_port: int
    flow_obspoint_id: int
    ip_version: int
    application_name: str
    interface_input: str
    direction: str
    cts_source_group_tag: int
    connection_initiator: str
    connection_count_new: int
    connection_server_packets_counter: int
    connection_client_packets_counter: int
    connection_server_network_bytes_counter: int
    connection_client_network_bytes_counter: int


class MacFlow(TableCounters, total=False):
    """Input MAC pair with optional datalink and IP fields."""

    ethertype: str
    vlan_input: int
    source_address: str
    destination_address: str
    interface_input: str
    ip_protocol: int


class IPv6Flow(TableCounters, total=False):
    """Forwarding details for an IPv6 address pair."""

    interface_output: str
    ip_version: int
    ip_tos: str


class MplsFlow(TypedDict, total=False):
    """MPLS label attributes and forwarding counters."""

    mpls_label_1_ttl: int
    mpls_label_1_experimental_bits: int
    mpls_label_1_type: int
    ipv4_pw_dest_address: str
    source_address: str
    interface_input: str
    interface_output: str
    packets: int


class Flow(TypedDict):
    """Counters and forwarding details for a flow."""

    by_ip_tos: NotRequired[dict[IpTos, TableCounters]]
    by_interface_input: NotRequired[dict[InterfaceName, TableCounters]]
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


class VrfFlow(TypedDict):
    """Forwarding information for a VRF cache record."""

    interface_input: NotRequired[str]
    interface_output: NotRequired[str]
    packets: NotRequired[int]


class Vrf(TypedDict):
    """Input VRF ID and its source and destination addresses."""

    vrf_id_input: int
    flows: dict[SourceAddress, dict[DestinationIPv4, VrfFlow]]


class CacheSummary(TypedDict):
    """Cache header, aging counts, and timeouts."""

    load: NotRequired[CpuLoad]
    time_source: NotRequired[str]
    cache_type: str
    event_aged: NotRequired[int]
    watermark_aged: NotRequired[int]
    emergency_aged: NotRequired[int]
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


ConnectionPorts = dict[
    InitiatorPort, dict[ResponderPort, dict[ProtocolNumber, ConnectionFlow]]
]
IPv6Inputs = dict[InterfaceName, dict[ProtocolNumber, IPv6Flow]]


class ShowFlowMonitorCacheResult(CacheSummary):
    """Cache counters and flows grouped by the reported endpoints."""

    vrfs: NotRequired[dict[VrfName, Vrf]]
    mac_flows: NotRequired[dict[MacAddress, dict[MacAddress, MacFlow]]]
    connection_flows: NotRequired[
        dict[InitiatorAddress, dict[ResponderAddress, ConnectionPorts]]
    ]
    ipv6_flows: NotRequired[dict[SourceAddress, dict[DestinationIPv6, IPv6Inputs]]]
    mpls_flows: NotRequired[
        dict[DestinationIPv4, dict[TcpFlags, dict[MplsLabel, MplsFlow]]]
    ]
    flows: NotRequired[dict[SourceAddress, dict[DestinationIPv4, PortPairs]]]


_AGING = {
    "Event aged": "event_aged",
    "Watermark aged": "watermark_aged",
    "Emergency aged": "emergency_aged",
}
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
_CONNECTION_LABELS = {
    label: label.lower().replace(" ", "_")
    for label in (
        "CONNECTION IPV4 INITIATOR ADDRESS",
        "CONNECTION IPV4 RESPONDER ADDRESS",
        "CONNECTION RESPONDER PORT",
        "FLOW OBSPOINT ID",
        "APPLICATION NAME",
        "CONNECTION INITIATOR",
        "CONNECTION COUNT NEW",
        "CONNECTION SERVER PACKETS COUNTER",
        "CONNECTION CLIENT PACKETS COUNTER",
        "CONNECTION INITIATOR PORT",
        "CONNECTION SERVER NETWORK BYTES COUNTER",
        "CONNECTION CLIENT NETWORK BYTES COUNTER",
    )
}

# The same counter and interface labels occur under several different flow keys.
_COMMON = {
    "INTERFACE INPUT": "interface_input",
    "IP PROTOCOL": "ip_protocol",
    "TIMESTAMP ABS FIRST": "timestamp_abs_first",
    "TIMESTAMP ABS LAST": "timestamp_abs_last",
}
_CONNECTION = {
    **_COMMON,
    **_CONNECTION_LABELS,
    "TRNS SOURCE PORT": "source_port",
    "TRNS DESTINATION PORT": "destination_port",
    "IP VERSION": "ip_version",
    "FLOW DIRECTION": "direction",
    "FLOW CTS SOURCE GROUP TAG": "cts_source_group_tag",
    "COUNTER BYTES LONG": "long_bytes",
}
_DATALINK = {
    **_COMMON,
    "DATALINK ETHERTYPE": "ethertype",
    "DATALINK VLAN INPUT": "vlan_input",
    "DATALINK MAC SOURCE ADDRESS INPUT": "mac_source_input",
    "DATALINK MAC DESTINATION ADDRESS INPUT": "mac_destination_input",
    "IPV4 SOURCE ADDRESS": "source_address",
    "IPV4 DESTINATION ADDRESS": "destination_address",
    "COUNTER BYTES LONG": "long_bytes",
    "COUNTER PACKETS LONG": "long_packets",
}
_IPV6 = {
    **_COMMON,
    "IPV6 SOURCE ADDRESS": "source_address",
    "IPV6 DESTINATION ADDRESS": "destination_address",
    "IP VERSION": "ip_version",
    "IP TOS": "ip_tos",
    "INTERFACE OUTPUT": "interface_output",
    "COUNTER PACKETS LONG": "long_packets",
    "COUNTER BYTES LAYER2 LONG": "layer2_long_bytes",
}
_MPLS = {
    "IPV4 DESTINATION ADDRESS": "destination_address",
    "TCP FLAGS": "tcp_flags",
    "MPLS LABEL 1 TTL": "mpls_label_1_ttl",
    "MPLS LABEL 1 EXPERIMENTAL-BITS": "mpls_label_1_experimental_bits",
    "MPLS LABEL 1 TYPE": "mpls_label_1_type",
    "MPLS LABEL 1": "mpls_label_1",
    "IPV4 PW DEST ADDRESS": "ipv4_pw_dest_address",
    "IPV4 SOURCE ADDRESS": "source_address",
    "INTERFACE INPUT": "interface_input",
    "INTERFACE OUTPUT": "interface_output",
    "COUNTER PACKETS": "packets",
}
_TEXT_FIELDS = {
    "interface_input",
    "interface_output",
    "source_address",
    "destination_address",
    "timestamp_abs_first",
    "timestamp_abs_last",
    "direction",
    "ip_tos",
    "ethertype",
    "mac_source_input",
    "mac_destination_input",
    "tcp_flags",
    "mpls_label_1",
    "ipv4_pw_dest_address",
    "connection_ipv4_initiator_address",
    "connection_ipv4_responder_address",
    "application_name",
    "connection_initiator",
}

_TIMEOUT = re.compile(
    r"(?:- )?(Active timeout|Inactive timeout|Updates sent)\s+\(\s*(\d+) secs\)\s+(\d+)"
)
_FORMATTED_TIMEOUT = re.compile(
    r"(?:- )?(Active timeout|Inactive timeout|Updates sent)"
    rf"\s+\(\s*({CELL}) secs\)\s+({CELL})"
)


def _protocols(
    result: ShowFlowMonitorCacheResult, keys: list[str], row: str
) -> dict[str, Flow]:
    src, dst, sport, dport, protocol = keys
    if not all(IPV4_ADDRESS_RE.fullmatch(ip) for ip in (src, dst)) or not all(
        v.isdecimal() for v in (sport, dport, protocol)
    ):
        raise ValueError(f"Invalid flow key: {row}")
    ports = result.setdefault("flows", {}).setdefault(src, {}).setdefault(dst, {})
    return ports.setdefault(sport, {}).setdefault(dport, {})


def _flow_fields(lines: list[str], labels: dict[str, str]) -> dict[str, str | int]:
    rows = []
    for line in lines:
        label, sep, value = line.partition(":")
        if not sep or label.upper() not in labels:
            raise ValueError(f"Unknown flow field: {line}")
        rows.append(label.upper() + sep + value)
    fields = read_fields(
        rows,
        labels,
        set(labels.values()) - _TEXT_FIELDS,
        strict=True,
        unique_labels=True,
    )
    for key in ("interface_input", "interface_output"):
        if key in fields:
            fields[key] = canonical_interface_name(str(fields[key]), os=OS.CISCO_IOSXE)
    return fields


def _connection(result: ShowFlowMonitorCacheResult, lines: list[str]) -> None:
    fields = _flow_fields(lines, _CONNECTION)
    src = str(fields.pop("connection_ipv4_initiator_address"))
    dst = str(fields.pop("connection_ipv4_responder_address"))
    if not all(IPV4_ADDRESS_RE.fullmatch(ip) for ip in (src, dst)):
        raise ValueError(f"Invalid connection address: {lines}")
    ports = (
        result.setdefault("connection_flows", {})
        .setdefault(src, {})
        .setdefault(dst, {})
    )
    responders = ports.setdefault(str(fields.pop("connection_initiator_port")), {})
    protocols = responders.setdefault(str(fields.pop("connection_responder_port")), {})
    add(
        protocols,
        str(fields.pop("ip_protocol")),
        cast(ConnectionFlow, fields),
        lines[0],
    )


def _datalink(result: ShowFlowMonitorCacheResult, lines: list[str]) -> None:
    fields = _flow_fields(lines, _DATALINK)
    src = str(fields.pop("mac_source_input"))
    dst = str(fields.pop("mac_destination_input"))
    if not all(MAC_ADDRESS_RE.fullmatch(mac) for mac in (src, dst)):
        raise ValueError(f"Invalid MAC flow: {lines}")
    destinations = result.setdefault("mac_flows", {}).setdefault(src, {})
    add(destinations, dst, cast(MacFlow, fields), lines[0])


def _ipv6(result: ShowFlowMonitorCacheResult, lines: list[str]) -> None:
    fields = _flow_fields(lines, _IPV6)
    src, dst = str(fields.pop("source_address")), str(fields.pop("destination_address"))
    try:
        IPv6Address(src)
        IPv6Address(dst)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv6 flow: {lines}") from exc
    inputs = result.setdefault("ipv6_flows", {}).setdefault(src, {}).setdefault(dst, {})
    protocols = inputs.setdefault(str(fields.pop("interface_input")), {})
    add(protocols, str(fields.pop("ip_protocol")), cast(IPv6Flow, fields), lines[0])


def _mpls(result: ShowFlowMonitorCacheResult, lines: list[str]) -> None:
    fields = _flow_fields(lines, _MPLS)
    dst = str(fields.pop("destination_address"))
    if not IPV4_ADDRESS_RE.fullmatch(dst):
        raise ValueError(f"Invalid MPLS destination: {lines}")
    flags = result.setdefault("mpls_flows", {}).setdefault(dst, {})
    labels = flags.setdefault(str(fields.pop("tcp_flags")), {})
    add(labels, str(fields.pop("mpls_label_1")), cast(MplsFlow, fields), lines[0])


_LAYOUTS = {
    "CONNECTION IPV4 INITIATOR ADDRESS": _connection,
    "DATALINK MAC DESTINATION ADDRESS INPUT": _datalink,
    "IPV6 SOURCE ADDRESS": _ipv6,
    "MPLS LABEL 1": _mpls,
}


def _other_flows(lines: list[str]) -> ShowFlowMonitorCacheResult | None:
    # A conventional five-tuple takes precedence even if extra labels occur.
    labels = {line.partition(":")[0].upper() for line in lines}
    if _KEYS.keys() <= labels or any(
        line.startswith("IPV4 SRC ADDR") for line in lines
    ):
        return None
    parse = next(
        (handler for label, handler in _LAYOUTS.items() if label in labels), None
    )
    if parse is None:
        return None
    starts = _RECORD.keys() | _LAYOUTS.keys() | {"DATALINK ETHERTYPE"}
    start = next(
        i for i, line in enumerate(lines) if line.partition(":")[0].upper() in starts
    )
    result = _summary(lines[:start], strict=True)
    record: list[str] = []
    for line in [*lines[start:], ""]:
        if line:
            record.append(line)
        elif record:
            try:
                parse(result, record)
            except KeyError as exc:
                raise ValueError(f"Missing flow key {exc}: {record}") from exc
            record = []
    return result


def _record(
    result: ShowFlowMonitorCacheResult, lines: list[str], *, strict: bool
) -> None:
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
        strict=strict,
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
    protocols = _protocols(result, keys, str(lines))
    if keys[-1] in protocols:
        raise ValueError(f"Duplicate flow {keys}")
    protocols[keys[-1]] = cast(Flow, fields)


def _vrf_record(result: ShowFlowMonitorCacheResult, lines: list[str]) -> None:
    match = re.fullmatch(r"IP VRF ID INPUT:\s+(\d+)\s+\((.+)\)", lines[0])
    if not match:
        raise ValueError(f"Invalid input VRF: {lines[0]}")
    vrf_id, name = match.groups()
    vrf = result.setdefault("vrfs", {}).setdefault(
        name, Vrf(vrf_id_input=int(vrf_id), flows={})
    )
    if vrf["vrf_id_input"] != int(vrf_id):
        raise ValueError(f"Conflicting VRF: {lines[0]}")
    labels = {
        k: v
        for k, v in _RECORD.items()
        if v in {"src", "dst", "interface_input", "interface_output", "packets"}
    }
    fields = read_fields(lines[1:], labels, {"packets"}, strict=True)
    src, dst = str(fields.pop("src", "")), str(fields.pop("dst", ""))
    if not IPV4_ADDRESS_RE.fullmatch(src) or not IPV4_ADDRESS_RE.fullmatch(dst):
        raise ValueError(f"Invalid VRF flow: {lines}")
    for key in ("interface_input", "interface_output"):
        if key in fields:
            fields[key] = canonical_interface_name(str(fields[key]), os=OS.CISCO_IOSXE)
    destinations = vrf["flows"].setdefault(src, {})
    if dst in destinations:
        raise ValueError(f"Duplicate VRF flow: {lines}")
    destinations[dst] = cast(VrfFlow, fields)


_IP_COLUMNS = "IPV4 SRC ADDR IPV4 DST ADDR TRNS SRC PORT TRNS DST PORT "
_MAC_COLUMNS = "DATALINK MAC SRC ADDR INPUT DATALINK MAC DST ADDR INPUT "
_TIMES = "time abs first time abs last bytes layer2 long"
_TABLES = {
    _IP_COLUMNS + "IP TOS IP PROT bytes long pkts long": (
        "ip_tos",
        "protocol",
        "long_bytes",
        "long_packets",
    ),
    _IP_COLUMNS + "INTF INPUT IP PROT pkts long " + _TIMES: (
        "interface_input",
        "protocol",
        "long_packets",
        "timestamp_abs_first",
        "timestamp_abs_last",
        "layer2_long_bytes",
    ),
    _MAC_COLUMNS + "bytes long " + _TIMES: (
        "long_bytes",
        "timestamp_abs_first",
        "timestamp_abs_last",
        "layer2_long_bytes",
    ),
}


def _table_cells(line: str, starts: list[int], count: int) -> list[str]:
    cells = re.findall(CELL, line)
    if len(cells) < count and len(starts) == count:
        # A blank counter or timestamp must not shift the remaining columns.
        cells = [
            line[a:b].strip()
            for a, b in zip(starts, [*starts[1:], len(line)], strict=True)
        ]
    if len(cells) != count or any(
        len(cell.split()) > 1 and not is_placeholder(cell) for cell in cells
    ):
        raise ValueError(f"Invalid flow table row: {line}")
    return cells


def _table_row(
    result: ShowFlowMonitorCacheResult,
    columns: tuple[str, ...],
    line: str,
    starts: list[int],
) -> None:
    mac = "protocol" not in columns
    width = 2 if mac else 4
    cells = _table_cells(line, starts, width + len(columns))
    values = dict(zip(columns, cells[width:], strict=True))
    counters = _counters(values, line)
    if mac:
        src, dst = cells[:2]
        if not all(MAC_ADDRESS_RE.fullmatch(v) for v in (src, dst)):
            raise ValueError(f"Invalid MAC flow: {line}")
        destinations = result.setdefault("mac_flows", {}).setdefault(src, {})
        add(destinations, dst, cast(MacFlow, counters), line)
        return
    protocol = values["protocol"]
    protocols = _protocols(result, [*cells[:4], protocol], line)
    if "ip_tos" in values:
        entries = protocols.setdefault(protocol, Flow()).setdefault("by_ip_tos", {})
        _insert(entries, values["ip_tos"], counters, line)
    else:
        entries = protocols.setdefault(protocol, Flow()).setdefault(
            "by_interface_input", {}
        )
        name = canonical_interface_name(values["interface_input"], os=OS.CISCO_IOSXE)
        _insert(entries, name, counters, line)


def _insert(
    entries: dict[str, TableCounters], key: str, counters: TableCounters, line: str
) -> None:
    if key in entries or is_placeholder(key):
        raise ValueError(f"Invalid or duplicate flow: {line}")
    entries[key] = counters


def _counters(values: dict[str, str], line: str) -> TableCounters:
    counters: dict[str, int | str] = {}
    for key, value in values.items():
        if key in {"protocol", "ip_tos", "interface_input"} or is_placeholder(value):
            continue
        if key.startswith("timestamp"):
            counters[key] = value
        elif value.isdecimal():
            counters[key] = int(value)
        else:
            raise ValueError(f"Invalid flow counter: {line}")
    return cast(TableCounters, counters)


def _timeout(fields: dict[str, object], match: re.Match[str]) -> None:
    label, seconds, count = match.groups()
    key = label.lower().replace(" ", "_")
    if label == "Updates sent":
        duration, total = "update_interval_seconds", "updates_sent"
    else:
        duration, total = key + "_seconds", key + "_flows"
    if duration in fields or total in fields:
        raise ValueError(f"Repeated cache counter: {match[0]}")
    for field, value in ((duration, seconds), (total, count)):
        if (number := counter_value(value, match[0])) is not None:
            fields[field] = number


def _summary(lines: list[str], *, strict: bool) -> ShowFlowMonitorCacheResult:
    fields: dict[str, object] = {}
    labels = []
    timeout = _FORMATTED_TIMEOUT if strict else _TIMEOUT
    for line in lines:
        if match := timeout.fullmatch(line):
            _timeout(fields, match)
        elif not strict:
            if line.startswith(
                ("- Active timeout", "- Inactive timeout", "Updates sent")
            ):
                raise ValueError(f"Invalid cache counter: {line}")
            labels.append(line)
        elif match := re.fullmatch(
            rf"- (Event|Watermark|Emergency) aged\s+({CELL})", line
        ):
            labels.append(f"{match[1]} aged: {match[2]}")
        elif line.startswith("Load for ") and "load" not in fields:
            if not (load := cpu_load(line.removeprefix("Load for "))):
                raise ValueError(f"Invalid cache load: {line}")
            fields["load"] = load
        elif line.startswith("Time source is ") and "time_source" not in fields:
            fields["time_source"] = line.removeprefix("Time source is ")
        else:
            labels.append(line)
    header = _HEADER | _AGING if strict else _HEADER
    fields.update(
        read_fields(
            labels, header, set(header.values()) - {"cache_type"}, strict=strict
        )
    )
    if "cache_type" not in fields:
        raise ValueError("Missing flow cache header")
    return cast(ShowFlowMonitorCacheResult, fields)


_EMPTY = "There are no cache entries to display."


def _cache_flows(
    lines: list[str], result: ShowFlowMonitorCacheResult, *, strict: bool
) -> None:
    record: list[str] = []
    table = False
    for raw in lines:
        line = raw.strip()
        if line.startswith("IPV4 SRC ADDR"):
            table = True
            result.setdefault("flows", {})
        elif not line and record:
            _record(result, record, strict=strict)
            record = []
        elif line.partition(":")[0].upper() in _RECORD:
            label, sep, value = line.partition(":")
            record.append(label.upper() + sep + value)
        elif table and re.match(r"\d+\.\d+\.\d+\.|\S+\s+\d+\.\d+\.\d+\.", line):
            keys = line.split()
            protocols = _protocols(result, keys, line)
            if keys[-1] in protocols:
                raise ValueError(f"Duplicate flow: {line}")
            protocols[keys[-1]] = Flow()
        elif strict and line:
            raise ValueError(f"Invalid cache record: {line}")
    if record:
        _record(result, record, strict=strict)


def _vrf_flows(lines: list[str], result: ShowFlowMonitorCacheResult) -> None:
    record: list[str] = []
    for line in lines:
        if not line:
            continue
        if line.startswith("IP VRF ID INPUT:") and record:
            _vrf_record(result, record)
            record = []
        label, sep, value = line.partition(":")
        if not sep or (label.upper() not in _RECORD and label != "IP VRF ID INPUT"):
            raise ValueError(f"Invalid cache record: {line}")
        record.append(label.upper() + sep + value)
    _vrf_record(result, record)


def _formatted_flows(lines: list[str], result: ShowFlowMonitorCacheResult) -> None:
    if lines[0] == _EMPTY:
        if extra := next((line for line in lines[1:] if line), None):
            raise ValueError(f"Unexpected row after empty cache: {extra}")
        result["flows"] = {}
        return
    if columns := _TABLES.get(" ".join(lines[0].split())):
        starts = []
        if len(lines) > 1 and re.fullmatch(r"=+(?:\s+=+)*", lines[1]):
            starts = [m.start() for m in re.finditer("=+", lines[1])]
            lines = lines[1:]
        for line in lines[1:]:
            if line:
                _table_row(result, columns, line, starts)
        return
    _vrf_flows(lines, result)


def _formatted_header(line: str) -> bool:
    return (
        line == _EMPTY
        or line.startswith("IP VRF ID INPUT:")
        or " ".join(line.split()) in _TABLES
    )


@register(
    OS.CISCO_IOSXE,
    r"show flow monitor (?P<name>\S+) cache format table",
    doc_template="show flow monitor <name> cache format table",
)
@register(
    OS.CISCO_IOSXE,
    r"show flow monitor (?P<name>\S+) cache format record",
    doc_template="show flow monitor <name> cache format record",
)
@register(OS.CISCO_IOSXE, r"show flow monitor (?P<name>\S+) cache")
class ShowFlowMonitorCacheParser(
    BaseParser[ShowFlowMonitorCacheResult, "ShowFlowMonitorCacheResultWithNulls"]
):
    """Parse flow monitor cache data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowFlowMonitorCacheResult:
        """Extract the reported values."""
        formatted = re.match(
            r"(?:\S+[>#]\s*)?show flow monitor \S+ cache format (?:record|table)\s*$",
            output.strip(),
            re.I | re.M,
        )
        output = command_body(
            output, r"show flow monitor \S+ cache(?: format (?:record|table))?"
        )
        lines = [line.strip() for line in output.splitlines()]
        index = next(
            (i for i, line in enumerate(lines) if _formatted_header(line)), None
        )
        if index is not None:
            result = _summary(lines[:index], strict=True)
            _formatted_flows(lines[index:], result)
            return result
        if other := _other_flows(lines):
            return other
        if formatted:
            start = next(
                (
                    i
                    for i, line in enumerate(lines)
                    if line.partition(":")[0].upper() in _RECORD
                ),
                len(lines),
            )
            result = _summary(lines[:start], strict=True)
            _cache_flows(lines[start:], result, strict=True)
            return result
        # The original cache format allows other labels among the known fields.
        result = _summary(lines, strict=False)
        if result.get("current_entries") == 0:
            result["flows"] = {}
        _cache_flows(lines, result, strict=False)
        return result
