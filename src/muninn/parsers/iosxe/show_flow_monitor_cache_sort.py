"""Parse IOS-XE flow cache rankings in record and table formats."""

import re
from collections.abc import Iterator
from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT, MAC_ADDRESS_RE
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._command_output import command_body
from ._fields import CELL, counter_value, is_placeholder, read_fields
from .show_flow_monitor_cache import TableCounters, _table_cells

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_flow_monitor_cache_sort import (
        ShowFlowMonitorCacheSortResultWithNulls,
    )


class SortedFlow(TableCounters, total=False):
    """One ranked IP, connection, or datalink flow."""

    source_address: str
    destination_address: str
    source_port: int
    destination_port: int
    interface_input: str
    interface_output: str
    direction: str
    ip_version: int
    ip_protocol: int
    ip_tos: str
    ip_ttl: int
    tcp_flags: str
    connection_ipv4_initiator_address: str
    connection_ipv4_responder_address: str
    connection_responder_port: int
    flow_obspoint_id: int
    application_name: str
    cts_source_group_tag: int
    connection_initiator: str
    connection_count_new: int
    connection_server_packets_counter: int
    connection_client_packets_counter: int
    connection_initiator_port: int
    connection_server_network_bytes_counter: int
    connection_client_network_bytes_counter: int
    ethertype: str
    vlan_input: int
    vlan_output: int
    dot1q_vlan_input: int
    dot1q_vlan_output: int
    dot1q_priority: int
    mac_source_input: str
    mac_destination_input: str
    mac_destination_output: str


class ShowFlowMonitorCacheSortResult(TypedDict):
    """Reported totals and flows in the CLI's sort order."""

    processed_flows: NotRequired[int]
    matched_flows: NotRequired[int]
    aggregated_flows: NotRequired[int]
    top_flows: NotRequired[int]
    flows: list[SortedFlow]


_COUNTS = {
    "Processed": "processed_flows",
    "Matched": "matched_flows",
    "Aggregated to": "aggregated_flows",
    "Showing the top": "top_flows",
}
_COUNT = re.compile(
    rf"(Processed|Matched|Aggregated to|Showing the top) ({CELL}) flows"
)
_LABELS = {
    "IPV4 SOURCE ADDRESS": "source_address",
    "IPV4 DESTINATION ADDRESS": "destination_address",
    "IPV6 SOURCE ADDRESS": "source_address",
    "IPV6 DESTINATION ADDRESS": "destination_address",
    "TRNS SOURCE PORT": "source_port",
    "TRNS DESTINATION PORT": "destination_port",
    "INTERFACE INPUT": "interface_input",
    "INTERFACE OUTPUT": "interface_output",
    "IP VERSION": "ip_version",
    "IP PROTOCOL": "ip_protocol",
    "IP TOS": "ip_tos",
    "IP TTL": "ip_ttl",
    "COUNTER PACKETS LONG": "long_packets",
    "COUNTER BYTES LONG": "long_bytes",
    "COUNTER BYTES LAYER2 LONG": "layer2_long_bytes",
    "TIMESTAMP ABS FIRST": "timestamp_abs_first",
    "TIMESTAMP ABS LAST": "timestamp_abs_last",
    **{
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
    },
    "FLOW DIRECTION": "direction",
    "FLOW CTS SOURCE GROUP TAG": "cts_source_group_tag",
}
_TEXT = {
    "source_address",
    "destination_address",
    "direction",
    "ip_tos",
    "tcp_flags",
    "interface_input",
    "interface_output",
    "timestamp_abs_first",
    "timestamp_abs_last",
    "connection_ipv4_initiator_address",
    "connection_ipv4_responder_address",
    "application_name",
    "connection_initiator",
    "ethertype",
    "mac_source_input",
    "mac_destination_input",
    "mac_destination_output",
}
_COUNTERS = (
    "long_bytes",
    "long_packets",
    "timestamp_abs_first",
    "timestamp_abs_last",
    "layer2_long_bytes",
)
_IP = (
    "source_address",
    "destination_address",
    "source_port",
    "destination_port",
    "direction",
    "ip_version",
)
_TABLES = {
    "IPV4 SRC ADDR IPV4 DST ADDR TRNS SRC PORT TRNS DST PORT "
    "FLOW DIRN IP VERSION IP TOS IP PROT IP TTL tcp flags": (
        *_IP,
        "ip_tos",
        "ip_protocol",
        "ip_ttl",
        "tcp_flags",
    ),
    "IPV6 SRC ADDR IPV6 DST ADDR TRNS SRC PORT TRNS DST PORT "
    "FLOW DIRN IP VERSION IP PROT IP TOS IP TTL tcp flags": (
        *_IP,
        "ip_protocol",
        "ip_tos",
        "ip_ttl",
        "tcp_flags",
    ),
    "DATALINK ETHERTYPE DATALINK VLAN INPUT DATALINK DOT1Q VLAN INPUT "
    "DATALINK DOT1Q PRIORITY DATALINK MAC SRC ADDR INPUT DATALINK MAC DST ADDR INPUT": (
        "ethertype",
        "vlan_input",
        "dot1q_vlan_input",
        "dot1q_priority",
        "mac_source_input",
        "mac_destination_input",
    ),
    "DATALINK ETHERTYPE DATALINK DOT1Q VLAN OUTPUT DATALINK DOT1Q PRIORITY "
    "DATALINK MAC DST ADDR OUTPUT DATALINK VLAN OUTPUT": (
        "ethertype",
        "dot1q_vlan_output",
        "dot1q_priority",
        "mac_destination_output",
        "vlan_output",
    ),
}
_COUNTER_HEADER = " bytes long pkts long time abs first time abs last bytes layer2 long"


def _validate(flow: SortedFlow, row: str) -> None:
    if not (
        {"source_address", "destination_address"} <= flow.keys()
        or {"connection_ipv4_initiator_address", "connection_ipv4_responder_address"}
        <= flow.keys()
        or "mac_destination_output" in flow
        or "mac_destination_input" in flow
    ):
        raise ValueError(f"Missing flow endpoints: {row}")
    for key, value in flow.items():
        if key.endswith("_address"):
            try:
                ip_address(str(value))
            except ValueError as exc:
                raise ValueError(f"Invalid flow address: {row}") from exc
        if key.startswith("mac_") and not MAC_ADDRESS_RE.fullmatch(str(value)):
            raise ValueError(f"Invalid flow MAC: {row}")


def _table(lines: list[str]) -> Iterator[tuple[SortedFlow, set[str], str]]:
    header = " ".join(lines[0].split())
    keys = _TABLES.get(header.removesuffix(_COUNTER_HEADER))
    if not keys or not header.endswith(_COUNTER_HEADER):
        raise ValueError(f"Invalid sorted flow header: {lines[0]}")
    columns = keys + _COUNTERS
    if len(lines) < 2 or not re.fullmatch(r"=+(?:\s+=+)*", lines[1].strip()):
        raise ValueError(f"Missing flow table separator: {lines[:2]}")
    starts = [m.start() for m in re.finditer("=+", lines[1])]
    if len(starts) != len(columns):
        raise ValueError(f"Invalid flow table columns: {lines[1]}")
    for line in lines[2:]:
        cells = _table_cells(line, starts, len(columns))
        fields: dict[str, int | str] = {}
        for key, value in zip(columns, cells, strict=True):
            if is_placeholder(value):
                continue
            if key in _TEXT:
                fields[key] = value
            elif (number := counter_value(value, line)) is not None:
                fields[key] = number
        # Lowercase headings label collected values, not flow keys.
        yield cast(SortedFlow, fields), set(keys) - {"tcp_flags"}, line


def _records(lines: list[str]) -> Iterator[tuple[SortedFlow, set[str], str]]:
    # Some captures double-space every line, including fields in a record.
    first = lines[0].partition(":")[0]
    if first not in {"IPV4 SOURCE ADDRESS", "IPV6 SOURCE ADDRESS", "TRNS SOURCE PORT"}:
        raise ValueError(f"Unexpected flow record: {lines[0]}")
    starts = [i for i, line in enumerate(lines) if line.startswith(first + ":")]
    if not starts or starts[0]:
        raise ValueError(f"Invalid first flow field: {lines[0]}")
    for start, end in zip(starts, [*starts[1:], len(lines)], strict=True):
        rows = lines[start:end]
        normalized = []
        keys = set()
        for row in rows:
            label, sep, value = row.partition(":")
            if not sep or label.upper() not in _LABELS:
                raise ValueError(f"Unknown flow field: {row}")
            if label.isupper():
                keys.add(_LABELS[label])
            normalized.append(label.upper() + sep + value)
        fields = read_fields(
            normalized, _LABELS, set(_LABELS.values()) - _TEXT, strict=True
        )
        for key in ("interface_input", "interface_output"):
            if key in fields:
                fields[key] = canonical_interface_name(
                    str(fields[key]), os=OS.CISCO_IOSXE
                )
        yield cast(SortedFlow, fields), keys, "\n".join(rows)


def _ranked_flows(lines: list[str]) -> list[SortedFlow]:
    if not lines:
        raise ValueError("No ranked flow data")
    rows = (
        _table(lines)
        if " SRC ADDR " in lines[0] or lines[0].lstrip().startswith("DATALINK ")
        else _records([line.strip() for line in lines])
    )
    seen = set()
    flows = []
    for flow, keys, row in rows:
        _validate(flow, row)
        identity = frozenset((k, v) for k, v in flow.items() if k in keys)
        if not identity or identity in seen:
            raise ValueError(f"Missing or duplicate flow key: {row}")
        seen.add(identity)
        flows.append(flow)
    if not flows:
        raise ValueError("No sorted flow rows")
    return flows


_SORT = r"show flow monitor (?P<name>\S+) cache sort(?: (?P<order>highest|lowest))? "
_TOP = r" top (?P<top>\d+) format table"
_PREFIX = "show flow monitor <name> cache sort [<order>] "
_SUFFIX = " top <top> format table"


@register(
    OS.CISCO_IOSXE,
    r"show flow monitor (?P<name>\S+) cache filter (?P<field>\S+) "
    rf"(?P<direction>input|output) (?P<interface>{INTERFACE_ARGUMENT}) "
    r"sort highest (?P<sort_field>\S+) (?P<sort_direction>\S+) (?:top )?(?P<top>\d+)",
    doc_template="show flow monitor <name> cache filter <field> <direction> "
    "<interface> sort highest <sort-field> <sort-direction> [top] <top>",
)
@register(
    OS.CISCO_IOSXE,
    r"show flow monitor (?P<name>\S+) cache sort application name top (?P<top>\d+)",
    doc_template="show flow monitor <name> cache sort application name top <top>",
)
@register(
    OS.CISCO_IOSXE,
    r"show flow monitor (?P<name>\S+) cache sort connection (?P<side>\S+) "
    r"counter bytes network long top (?P<top>\d+)",
    doc_template="show flow monitor <name> cache sort connection <side> "
    "counter bytes network long top <top>",
)
@register(
    OS.CISCO_IOSXE,
    _SORT + r"counter (?P<counter>\S+)(?: (?P<layer>layer2))? long" + _TOP,
    doc_template=_PREFIX + "counter <counter> [<layer>] long" + _SUFFIX,
)
@register(
    OS.CISCO_IOSXE,
    _SORT
    + r"datalink (?P<protocol>\S+)(?: priority| vlan (?P<direction>input|output))?"
    + _TOP,
    doc_template=_PREFIX
    + "datalink <protocol> [priority | vlan <direction>]"
    + _SUFFIX,
)
@register(
    OS.CISCO_IOSXE,
    r"show flow monitor (?P<name>\S+) cache sort (?P<order>highest|lowest) "
    r"datalink (?P<protocol>\S+)(?: (?P<endpoint>source|destination) address)? "
    r"(?P<direction>input|output)" + _TOP,
    doc_template="show flow monitor <name> cache sort <order> datalink <protocol> "
    "[<endpoint> address] <direction>" + _SUFFIX,
)
@register(
    OS.CISCO_IOSXE,
    _SORT + "flow direction" + _TOP,
    doc_template=_PREFIX + "flow direction" + _SUFFIX,
)
@register(
    OS.CISCO_IOSXE,
    _SORT + r"ipv4 (?P<feature>\S+)(?: address)?" + _TOP,
    doc_template=_PREFIX + "ipv4 <feature> [address]" + _SUFFIX,
)
@register(
    OS.CISCO_IOSXE,
    _SORT + r"ipv6 (?P<feature>\S+)(?: address)?" + _TOP,
    doc_template=_PREFIX + "ipv6 <feature> [address]" + _SUFFIX,
)
@register(
    OS.CISCO_IOSXE,
    _SORT + r"timestamp absolute (?P<time>\S+)" + _TOP,
    doc_template=_PREFIX + "timestamp absolute <time>" + _SUFFIX,
)
@register(
    OS.CISCO_IOSXE,
    _SORT + r"transport (?:tcp flags|(?P<port>\S+(?: port)?))" + _TOP,
    doc_template=_PREFIX + "transport (tcp flags | <port>)" + _SUFFIX,
)
class ShowFlowMonitorCacheSortParser(
    BaseParser[
        ShowFlowMonitorCacheSortResult, "ShowFlowMonitorCacheSortResultWithNulls"
    ]
):
    """Parse sorted flow monitor cache entries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowFlowMonitorCacheSortResult:
        """Keep the ranking even when non-adjacent rows share endpoints."""
        body = command_body(
            output, r"sh(?:ow)? flow monitor \S+ ca(?:che)? (?:filter|sort) [^|]+"
        )
        lines = [line.rstrip() for line in body.splitlines() if line.strip()]
        counts: dict[str, int] = {}
        while lines and (match := _COUNT.fullmatch(lines[0].strip())):
            key = _COUNTS[match[1]]
            if key in counts:
                raise ValueError(f"Duplicate flow total: {lines[0]}")
            if (value := counter_value(match[2], lines[0])) is not None:
                counts[key] = value
            lines.pop(0)
        if not counts:
            raise ValueError(f"Missing sorted flow totals: {lines[:1]}")
        result = cast(ShowFlowMonitorCacheSortResult, counts)
        result["flows"] = _ranked_flows(lines)
        return result
