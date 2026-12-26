"""Parse Junos 'show interfaces extensive' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._interface_details import (
    LogicalInterface,
    PhysicalInterface,
    logical_interface,
    physical_field,
)
from muninn.parsers.juniper_junos._interface_tables import (
    LACP_HEADING,
    LacpStatistics,
    QueueNumber,
    aligned_columns,
    blocks,
    counter_columns,
    counters,
    insert,
    interface_name,
    lacp_row,
    lines_for,
    number,
    physical_header,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_interfaces_extensive import (
        ShowInterfacesExtensiveResultWithNulls,
    )


CounterName = Annotated[str, SchemaDoc("Counter label printed in the section.")]
ListType = Annotated[str, SchemaDoc("Aggregate member list type.")]


class TrafficCounts(TypedDict):
    """Traffic counters and optional rates."""

    input_bytes: NotRequired[int]
    output_bytes: NotRequired[int]
    input_packets: NotRequired[int]
    output_packets: NotRequired[int]
    input_rate_bps: NotRequired[int]
    output_rate_bps: NotRequired[int]
    input_rate_pps: NotRequired[int]
    output_rate_pps: NotRequired[int]


class TrafficStatistics(TrafficCounts):
    """Traffic statistics with a separate IPv6 subsection."""

    ipv6_transit_statistics: NotRequired[TrafficCounts]


class LacpInfo(TypedDict):
    """LACP system and port identifiers for one role."""

    system_priority: NotRequired[int]
    system_identifier: NotRequired[str]
    port_priority: NotRequired[int]
    port_number: NotRequired[int]
    port_key: NotRequired[int]


class MarkerStatistics(TypedDict):
    """Marker protocol frame counters."""

    marker_rx: NotRequired[int]
    resp_tx: NotRequired[int]
    unknown_rx: NotRequired[int]
    illegal_rx: NotRequired[int]


class MemberLink(TrafficCounts):
    """Member traffic and protocol information."""

    actor: NotRequired[LacpInfo]
    partner: NotRequired[LacpInfo]
    lacp_statistics: NotRequired[LacpStatistics]
    marker_statistics: NotRequired[MarkerStatistics]


class MemberList(TypedDict):
    """State of a member list and the physical interfaces in it."""

    status: str
    interfaces: NotRequired[dict[InterfaceName, str]]


class LogicalInterfaceEntry(LogicalInterface):
    """Traffic statistics and optional aggregate membership."""

    traffic_statistics: NotRequired[TrafficStatistics]
    local_statistics: NotRequired[TrafficStatistics]
    transit_statistics: NotRequired[TrafficStatistics]
    bundle: NotRequired[TrafficCounts]
    adaptive_statistics: NotRequired[dict[CounterName, int]]
    links: NotRequired[dict[InterfaceName, MemberLink]]
    aggregate_member_links: NotRequired[int]
    member_lists: NotRequired[dict[ListType, MemberList]]


class Damping(TypedDict):
    """Link damping parameters and state."""

    half_life_seconds: NotRequired[int]
    max_suppress_seconds: NotRequired[int]
    reuse: NotRequired[int]
    suppress: NotRequired[int]
    state: NotRequired[str]


class QueueCounters(TypedDict):
    """Packet counters by queue number."""

    queued_packets: NotRequired[int]
    transmitted_packets: NotRequired[int]
    dropped_packets: NotRequired[int]


class MacCounters(TypedDict):
    """Receive and transmit columns of a MAC statistic."""

    receive: NotRequired[int]
    transmit: NotRequired[int]


class NegotiationSettings(TypedDict):
    """Link parameters for one side of the negotiation."""

    link_mode: NotRequired[str]
    flow_control: NotRequired[str]
    remote_fault: NotRequired[str]


class Autonegotiation(TypedDict):
    """Negotiation status and the reported link parameters."""

    negotiation_status: NotRequired[str]
    link_partner: NotRequired[NegotiationSettings]
    local_resolution: NotRequired[NegotiationSettings]


class TransmitQueue(TypedDict):
    """Bandwidth and buffer allocations for a forwarding class."""

    forwarding_class: NotRequired[str]
    bandwidth_percent: NotRequired[int]
    bandwidth_bps: NotRequired[int]
    buffer_percent: NotRequired[int]
    buffer_usec: NotRequired[int]
    priority: NotRequired[str]
    limit: NotRequired[str]


class CosInformation(TypedDict):
    """Class-of-service queue allocations."""

    direction: NotRequired[str]
    transmit_queues: NotRequired[dict[QueueNumber, TransmitQueue]]


class PhysicalInterfaceEntry(PhysicalInterface):
    """Physical counters and attributes in detail and extensive output."""

    damping: NotRequired[Damping]
    traffic_statistics: NotRequired[TrafficStatistics]
    lsi_traffic_statistics: NotRequired[TrafficCounts]
    dropped_traffic_due_to_stp_state: NotRequired[TrafficCounts]
    input_errors: NotRequired[dict[CounterName, int]]
    output_errors: NotRequired[dict[CounterName, int]]
    ingress_queues_supported: NotRequired[int]
    ingress_queues_in_use: NotRequired[int]
    ingress_queues: NotRequired[dict[QueueNumber, QueueCounters]]
    egress_queues_supported: NotRequired[int]
    egress_queues_in_use: NotRequired[int]
    egress_queues: NotRequired[dict[QueueNumber, QueueCounters]]
    mapped_forwarding_classes: NotRequired[dict[QueueNumber, str]]
    pcs_statistics_seconds: NotRequired[dict[CounterName, int]]
    ethernet_fec_statistics: NotRequired[dict[CounterName, int]]
    mac_statistics: NotRequired[dict[CounterName, MacCounters]]
    filter_statistics: NotRequired[dict[CounterName, int]]
    autonegotiation: NotRequired[Autonegotiation]
    destination_slot: NotRequired[int]
    destination_slot_hex: NotRequired[str]
    cos_information: NotRequired[CosInformation]
    logical_interfaces: NotRequired[dict[InterfaceName, LogicalInterfaceEntry]]


class ShowInterfacesExtensiveResult(TypedDict):
    """Physical and logical interfaces with all reported counter sections."""

    interfaces: dict[InterfaceName, PhysicalInterfaceEntry]


_TRAFFIC = {
    "Traffic statistics:": "traffic_statistics",
    "Label-switched interface (LSI) traffic statistics:": "lsi_traffic_statistics",
    "Dropped traffic statistics due to STP State:": "dropped_traffic_due_to_stp_state",
    "Local statistics:": "local_statistics",
    "Transit statistics:": "transit_statistics",
}
_COUNT = re.compile(
    r"(Input|Output)\s+(bytes|packets)\s*:\s+(\S+)(?:\s+(\S+) (bps|pps))?"
)


def _traffic(lines: list[str], fields: dict[str, object]) -> None:
    traffic: dict[str, object] = {}
    insert(fields, _TRAFFIC[" ".join(lines[0].split())], traffic, lines[0])
    current: dict[str, object] = traffic
    for line in lines[1:]:
        if line == "IPv6 transit statistics:":
            current = dict[str, object]()
            insert(traffic, "ipv6_transit_statistics", current, line)
            continue
        match = _COUNT.fullmatch(line)
        if not match:
            raise ValueError(f"Invalid traffic statistic: {line}")
        direction = match[1].lower()
        unit = "bps" if match[2] == "bytes" else "pps"
        if match[5] and match[5] != unit:
            raise ValueError(f"Unexpected traffic rate: {line}")
        keys = (f"{direction}_{match[2]}", f"{direction}_rate_{unit}")
        for key, value in counters(line, [match[3], match[4] or ""], keys).items():
            insert(current, key, value, line)


def _named_counts(lines: list[str]) -> dict[str, int]:
    result: dict[str, int] = {}
    for line in lines:
        for part in line.rstrip(",").split(","):
            match = re.fullmatch(r"([\w /-]+?)\s*(?::\s*|\s{2,})(\S+)", part.strip())
            if not match:
                raise ValueError(f"Invalid counter row: {line}")
            if populated(match[2]):
                if not match[2].isdecimal():
                    raise ValueError(f"Invalid counter: {line}")
                insert(result, match[1], int(match[2]), line)
    return result


def _mac(lines: list[str]) -> dict[str, MacCounters]:
    result: dict[str, MacCounters] = {}
    for line in lines[1:]:
        parts = re.split(r"\s{2,}", line)
        if len(parts) not in (2, 3):
            raise ValueError(f"Invalid MAC statistic: {line}")
        values = counter_columns(
            line,
            lines[0],
            ("Receive", "Transmit"),
            label=parts[0],
        )
        row = cast(MacCounters, counters(line, values, ("receive", "transmit")))
        insert(result, parts[0], row, line)
    return result


def _queues(lines: list[str], fields: dict[str, object]) -> None:
    match = re.fullmatch(
        r"(Ingress|Egress) queues: (\S+) supported, (\S+) in use", lines[0]
    )
    if not match:
        raise ValueError(f"Invalid queue summary: {lines[0]}")
    name = match[1].lower() + "_queues"
    for key, value in counters(
        lines[0], [match[2], match[3]], (name + "_supported", name + "_in_use")
    ).items():
        insert(fields, key, value, lines[0])
    if len(lines) == 1:
        return
    if (
        " ".join(lines[1].split())
        != "Queue counters: Queued packets Transmitted packets Dropped packets"
    ):
        raise ValueError(f"Invalid queue heading: {lines[1]}")
    queues: dict[str, QueueCounters] = {}
    for line in lines[2:]:
        number = line.split()[0]
        values = counter_columns(
            line, lines[1], ("Queued packets", "Transmitted packets", "Dropped packets")
        )
        if not number.isdecimal():
            raise ValueError(f"Invalid queue number: {line}")
        row = counters(
            line, values, ("queued_packets", "transmitted_packets", "dropped_packets")
        )
        insert(queues, number, cast(QueueCounters, row), line)
    insert(fields, name, queues, lines[0])


def _mappings(lines: list[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in lines:
        match = re.fullmatch(r"(\d+)\s+(.+)", line)
        if not match:
            raise ValueError(f"Invalid queue mapping: {line}")
        if populated(match[2]):
            insert(result, match[1], match[2], line)
    return result


def _cos_row(line: str, ends: list[int]) -> TransmitQueue:
    parts = line.split()
    if len(parts) < 3 or not parts[0].isdecimal():
        raise ValueError(f"Invalid CoS queue: {line}")
    start = line.index(parts[1], len(parts[0]))
    if start >= ends[0]:
        parts.insert(1, "")
    parts[2:] = aligned_columns(line, start + len(parts[1]), ends[1:])
    row = cast(
        TransmitQueue,
        counters(
            line,
            parts[2:6],
            (
                "bandwidth_percent",
                "bandwidth_bps",
                "buffer_percent",
                "buffer_usec",
            ),
        ),
    )
    if populated(parts[1]):
        row["forwarding_class"] = parts[1]
    if populated(parts[6]):
        row["priority"] = parts[6]
    if populated(parts[7]):
        row["limit"] = parts[7]
    return row


def _cos(lines: list[str]) -> CosInformation:
    info = CosInformation()
    ends: list[int] = []
    for line in lines:
        if match := re.fullmatch(r"Direction\s*:\s+(\S+)", line):
            if populated(match[1]):
                insert(cast(dict[str, object], info), "direction", match[1], line)
        elif (
            " ".join(line.split())
            == "CoS transmit queue Bandwidth Buffer Priority Limit"
        ):
            ends = [m.end() for m in re.finditer(r"\S+", line)][2:]
        elif (
            " ".join(line.split()) in {"% bps % usec", "%% bps %% usec"}
            and len(ends) == 5
        ):
            # The second heading is indented under Bandwidth and Buffer.
            units = [m.end() for m in re.finditer(r"\S+", line.replace("%%", "%"))]
            ends[1:3] = [ends[2] - units[-1] + end for end in units]
        elif len(ends) == 7:
            row = _cos_row(line, ends)
            insert(info.setdefault("transmit_queues", {}), line.split()[0], row, line)
        else:
            raise ValueError(f"Invalid CoS heading: {line}")
    return info


def _negotiation(lines: list[str]) -> Autonegotiation:
    result: dict[str, object] = {}
    current: dict[str, object] | None = None
    for line in lines:
        if line.startswith("Negotiation status: "):
            if populated(value := line.removeprefix("Negotiation status: ")):
                insert(result, "negotiation_status", value, line)
        elif line in {"Link partner:", "Local resolution:"}:
            current = {}
            key = "link_partner" if line == "Link partner:" else "local_resolution"
            insert(result, key, current, line)
        elif current is not None:
            for part in line.split(", "):
                label, _, value = part.partition(": ")
                if (
                    label not in {"Link mode", "Flow control", "Remote fault"}
                    or not value
                ):
                    raise ValueError(f"Invalid link parameter: {line}")
                if populated(value):
                    insert(current, label.lower().replace(" ", "_"), value, line)
        else:
            raise ValueError(f"Invalid autonegotiation row: {line}")
    return cast(Autonegotiation, result)


_DAMPING = re.compile(
    r"Damping\s*:\s+half-life: (\S+) sec, max-suppress: (\S+) sec, "
    r"reuse: (\S+), suppress: (\S+), state: (.+)"
)
_SECTIONS = {
    "Input errors:": "input_errors",
    "Output errors:": "output_errors",
    "PCS statistics Seconds": "pcs_statistics_seconds",
    "Ethernet FEC statistics Errors": "ethernet_fec_statistics",
    "Filter statistics:": "filter_statistics",
}
_TABLES = {
    "Queue number: Mapped forwarding classes": ("mapped_forwarding_classes", _mappings),
    "Autonegotiation information:": ("autonegotiation", _negotiation),
    "CoS information:": ("cos_information", _cos),
}


def _section(lines: list[str], fields: dict[str, object]) -> None:
    heading = " ".join(lines[0].split())
    if heading in _TRAFFIC:
        _traffic(lines, fields)
    elif heading in _SECTIONS:
        insert(fields, _SECTIONS[heading], _named_counts(lines[1:]), lines[0])
    elif heading == "MAC statistics: Receive Transmit":
        insert(fields, "mac_statistics", _mac(lines), lines[0])
    elif heading in _TABLES:
        key, read = _TABLES[heading]
        insert(fields, key, read(lines[1:]), lines[0])
    elif heading.startswith(("Ingress queues:", "Egress queues:")):
        _queues(lines, fields)
    elif heading == "Packet Forwarding Engine configuration:":
        for line in lines[1:]:
            if not (
                match := re.fullmatch(
                    r"Destination slot: (\d+) \((0x[\da-fA-F]+)\)", line
                )
            ):
                raise ValueError(f"Invalid forwarding engine configuration: {line}")
            insert(fields, "destination_slot", int(match[1]), line)
            insert(fields, "destination_slot_hex", match[2], line)
    else:
        raise ValueError(f"Unknown interface section: {lines[0]}")


def _damping(damp: re.Match[str], line: str) -> Damping:
    damping = cast(
        Damping,
        counters(
            line,
            list(damp.groups()[:4]),
            ("half_life_seconds", "max_suppress_seconds", "reuse", "suppress"),
        ),
    )
    if populated(damp[5]):
        damping["state"] = damp[5]
    return damping


def _physical(lines: list[str]) -> tuple[str, PhysicalInterfaceEntry]:
    name, state = physical_header(lines[0])
    fields = cast(dict[str, object], state)
    section: list[str] = []
    for line in lines[1:]:
        heading = " ".join(line.split())
        if (
            line.startswith("Flow control: ")
            and section
            and section[0] == "Autonegotiation information:"
        ):
            section.append(line)
        elif physical_field(fields, line):
            if section:
                _section(section, fields)
                section = []
        elif damp := _DAMPING.fullmatch(line):
            insert(fields, "damping", _damping(damp, line), line)
        elif heading in _HEADINGS or line.startswith(
            ("Ingress queues:", "Egress queues:")
        ):
            if section:
                _section(section, fields)
            section = [line]
        elif section:
            section.append(line)
        else:
            raise ValueError(f"Invalid interface property: {line}")
    if section:
        _section(section, fields)
    return name, cast(PhysicalInterfaceEntry, fields)


_HEADINGS = (
    set(_TRAFFIC)
    | set(_SECTIONS)
    | set(_TABLES)
    | {"Packet Forwarding Engine configuration:", "MAC statistics: Receive Transmit"}
)


def _member_counts(fields: dict[str, object], line: str) -> None:
    match = re.fullmatch(r"(Input|Output)\s*:\s+(.+)", line)
    if not match:
        raise ValueError(f"Invalid aggregate counters: {line}")
    direction = match[1].lower()
    keys = (
        f"{direction}_packets",
        f"{direction}_rate_pps",
        f"{direction}_bytes",
        f"{direction}_rate_bps",
    )
    for key, value in counters(line, match[2].split(), keys).items():
        insert(fields, key, value, line)


def _link_counts(entry: LogicalInterfaceEntry, lines: list[str]) -> None:
    link = None
    for line in lines:
        if re.fullmatch(r"\S+\.\d+", line):
            link = MemberLink()
            insert(entry.setdefault("links", {}), interface_name(line), link, line)
        elif link is not None:
            _member_counts(cast(dict[str, object], link), line)
        else:
            raise ValueError(f"Missing member link: {line}")


_LACP_INFO = "LACP info: Role System System Port Port Port"
_MARKER = "Marker Statistics: Marker Rx Resp Tx Unknown Rx Illegal Rx"


def _member_table(entry: LogicalInterfaceEntry, heading: str, lines: list[str]) -> None:
    for line in lines[1:]:
        if (
            heading == _LACP_INFO
            and " ".join(line.split()) == "priority identifier priority number key"
        ):
            continue
        name = line.split()[0]
        link = entry.setdefault("links", {}).setdefault(
            interface_name(name), MemberLink()
        )
        fields = cast(dict[str, object], link)
        if heading == _LACP_INFO:
            match = re.fullmatch(
                r"\S+\s+(Actor|Partner)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", line
            )
            if not match:
                raise ValueError(f"Invalid LACP info: {line}")
            info = cast(
                LacpInfo,
                counters(
                    line,
                    [match[2], match[4], match[5], match[6]],
                    ("system_priority", "port_priority", "port_number", "port_key"),
                ),
            )
            if populated(match[3]):
                info["system_identifier"] = match[3]
            insert(fields, match[1].lower(), info, line)
        elif heading == LACP_HEADING:
            insert(fields, "lacp_statistics", lacp_row(line, lines[0])[1], line)
        else:
            values = counter_columns(
                line, lines[0], ("Marker Rx", "Resp Tx", "Unknown Rx", "Illegal Rx")
            )
            row = counters(
                line, values, ("marker_rx", "resp_tx", "unknown_rx", "illegal_rx")
            )
            insert(fields, "marker_statistics", row, line)


def _lists(entry: LogicalInterfaceEntry, lines: list[str]) -> None:
    current = None
    interfaces = False
    for line in lines:
        if line == "Interfaces:" and current is not None:
            interfaces = True
            continue
        parts = line.split()
        if len(parts) != 2:
            raise ValueError(f"Invalid aggregate member list: {line}")
        if interfaces and current is not None:
            insert(
                current.setdefault("interfaces", {}),
                interface_name(parts[0]),
                parts[1],
                line,
            )
        else:
            current = MemberList(status=parts[1])
            insert(entry.setdefault("member_lists", {}), parts[0], current, line)


_UNIT_HEADERS = {
    "Bundle:",
    "Link:",
    "Adaptive Statistics:",
    _LACP_INFO,
    LACP_HEADING,
    _MARKER,
    "List-Type Status",
    "Traffic statistics:",
    "Local statistics:",
    "Transit statistics:",
    "Statistics Packets pps Bytes bps",
}


def _unit_section(entry: LogicalInterfaceEntry, lines: list[str]) -> None:
    heading = " ".join(lines[0].split())
    fields = cast(dict[str, object], entry)
    if heading in _TRAFFIC:
        _traffic(lines, fields)
    elif heading == "Bundle:":
        bundle: dict[str, object] = {}
        for line in lines[1:]:
            _member_counts(bundle, line)
        insert(fields, "bundle", bundle, lines[0])
    elif heading == "Adaptive Statistics:":
        insert(fields, "adaptive_statistics", _named_counts(lines[1:]), lines[0])
    elif heading == "Link:":
        _link_counts(entry, lines[1:])
    elif heading in {_LACP_INFO, LACP_HEADING, _MARKER}:
        _member_table(entry, heading, lines)
    elif heading == "List-Type Status":
        _lists(entry, lines[1:])
    elif heading != "Statistics Packets pps Bytes bps" or len(lines) > 1:
        raise ValueError(f"Invalid unit statistics: {lines[-1]}")


def _logical(block: list[str]) -> LogicalInterfaceEntry:
    unit, lines = logical_interface(block)
    entry = cast(LogicalInterfaceEntry, unit)
    section: list[str] = []
    for line in lines:
        if " ".join(line.split()) in _UNIT_HEADERS:
            if section:
                _unit_section(entry, section)
            section = [line]
        elif match := re.fullmatch(r"Aggregate member links: (\S+)", line):
            if not populated(match[1]):
                continue
            insert(
                cast(dict[str, object], entry),
                "aggregate_member_links",
                number(match[1], line),
                line,
            )
        elif section:
            section.append(line)
        else:
            raise ValueError(f"Invalid logical interface statistic: {line}")
    if section:
        _unit_section(entry, section)
    return entry


@register(
    OS.JUNIPER_JUNOS,
    r"show interfaces extensive (?P<interface>[a-zA-Z][\w./:-]*)",
    doc_template="show interfaces extensive <interface>",
)
@register(
    OS.JUNIPER_JUNOS,
    r"show interfaces (?P<interface>[a-zA-Z][\w./:-]*) extensive",
    doc_template="show interfaces <interface> extensive",
)
@register(
    OS.JUNIPER_JUNOS,
    r"show interfaces (?P<interface>[a-zA-Z][\w./:-]*) detail",
    doc_template="show interfaces <interface> detail",
)
@register(OS.JUNIPER_JUNOS, "show interfaces extensive")
class ShowInterfacesExtensiveParser(
    BaseParser[ShowInterfacesExtensiveResult, "ShowInterfacesExtensiveResultWithNulls"]
):
    """Read show interfaces extensive on Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesExtensiveResult:
        """Read detail and extensive reports with optional logical units."""
        lines = lines_for(
            output, r"show interfaces (?:extensive(?: \S+)?|\S+ (?:extensive|detail))"
        )
        interfaces: dict[str, PhysicalInterfaceEntry] = {}
        for block in blocks(lines, "Physical interface:"):
            sections = blocks(block, "Logical interface ")
            name, entry = _physical(next(sections))
            insert(interfaces, name, entry, block[0])
            for logical in sections:
                unit = _logical(logical)
                insert(
                    entry.setdefault("logical_interfaces", {}),
                    unit["name"],
                    unit,
                    logical[0],
                )
        if not interfaces:
            raise ValueError("Missing physical interfaces")
        return {"interfaces": interfaces}
