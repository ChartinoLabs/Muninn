"""Parse IOS-XE 'show mrp ring' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._security import Lines, is_reported
from ._timing import Fields, add, blocks, interface, lines, present, read_field

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mrp_ring import ShowMrpRingResultWithNulls


RingId = Annotated[str, SchemaDoc("MRP ring number.")]
RingPortId = Annotated[str, SchemaDoc("Port number within the ring.")]


class RingPort(TypedDict, total=False):
    """Ring port identity and forwarding state."""

    mac_address: str
    interface: str
    status: str


class BestManager(TypedDict, total=False):
    """Manager selected for the ring."""

    mac_address: str
    priority: int


class MrpRing(TypedDict, total=False):
    """MRP ring configuration, status, and timers."""

    configured: bool
    profile_ms: int
    mode: str
    priority: int
    operational_mode: str
    source: str
    license: str
    gateway_status: str
    best_manager: BestManager
    network_topology: str
    network_status: str
    ports: dict[RingPortId, RingPort]
    vlan_id: str
    domain_name: str
    domain_id: str
    topology_change_request_interval_ms: int
    topology_change_repeat_count: int
    short_test_frame_interval_ms: int
    default_test_frame_interval_ms: int
    operational_test_frame_interval_ms: int
    test_monitoring_interval_count: int
    test_monitoring_extended_interval_count: int
    link_down_timer_interval_ms: int
    link_up_timer_interval_ms: int
    link_change_count_ms: int


class ShowMrpRingResult(TypedDict):
    """MRP rings including explicitly unconfigured ring numbers."""

    rings: dict[RingId, MrpRing]


def _milliseconds(value: str) -> int | None:
    match = re.fullmatch(r"(.+?)\s*ms", value)
    if not match:
        raise ValueError(value)
    return int(match[1]) if present(match[1]) else None


_FIELDS: Fields = {
    "Profile": ("profile_ms", _milliseconds),
    "Mode": ("mode", str),
    "Priority": ("priority", int),
    "Operational Mode": ("operational_mode", str),
    "From": ("source", str),
    "License": ("license", lambda v: v if is_reported(v) else None),
    "Network Topology": ("network_topology", str),
    "Network Status": ("network_status", str),
    "VLAN ID": ("vlan_id", str),
    "Domain Name": ("domain_name", str),
    "Domain ID": ("domain_id", str),
    "Topology Change Request Interval": (
        "topology_change_request_interval_ms",
        _milliseconds,
    ),
    "Topology Change Repeat Count": ("topology_change_repeat_count", int),
    "Short Test Frame Interval": ("short_test_frame_interval_ms", _milliseconds),
    "Default Test Frame Interval": ("default_test_frame_interval_ms", _milliseconds),
    "Operational Test Frame Interval": (
        "operational_test_frame_interval_ms",
        _milliseconds,
    ),
    "Test Monitoring Interval Count": ("test_monitoring_interval_count", int),
    "Test Monitoring Extended Interval Count": (
        "test_monitoring_extended_interval_count",
        int,
    ),
    "Link Down Timer Interval": ("link_down_timer_interval_ms", _milliseconds),
    "Link Up Timer Interval": ("link_up_timer_interval_ms", _milliseconds),
    "Link Change (Up or Down) count": ("link_change_count_ms", _milliseconds),
}

_MANAGER: Fields = {"MAC Address": ("mac_address", str), "Priority": ("priority", int)}
_PORT: Fields = {
    "MAC Address": ("mac_address", str),
    "Interface": ("interface", interface),
    "Status": ("status", str),
}


def _port_field(entry: dict[str, object], label: str, value: str, line: str) -> None:
    if (
        label == "Interface"
        and present(value)
        and not INTERFACE_NAME_RE.fullmatch(value)
    ):
        raise ValueError(f"Invalid ring port: {line}")
    read_field(entry, _PORT, f"{label}: {value}")


def _ports(header: re.Match[str], rows: Lines, body: list[str]) -> dict[str, RingPort]:
    left: dict[str, object] = {}
    right: dict[str, object] = {}
    if header[1] == header[2]:
        raise ValueError(f"Duplicate ring port: {header[0]}")
    while pair := rows.take(r"(MAC Address|Interface|Status)\s*:(.*?)(?:\1\s*:(.*))?"):
        # Lines strips indentation. Consult the original line when only one
        # port prints the field, so a blank left column stays blank.
        raw = body[-len(rows.rows) - 1]
        target = right if raw.index(pair[1]) >= header[0].rindex("Port") else left
        _port_field(target, pair[1], pair[2].strip(), raw)
        if pair[3] is not None:
            _port_field(right, pair[1], pair[3].strip(), raw)
    if not left and not right:
        raise ValueError(f"Missing ring port data: {rows.next_line or header[0]}")
    return {header[1]: cast(RingPort, left), header[2]: cast(RingPort, right)}


def _ring(body: list[str]) -> MrpRing:
    rows = Lines("\n".join(body))
    entry: dict[str, object] = {}
    while rows.rows:
        if rows.take(r"Gateway\s*:"):
            status = rows.expect(r"Status\s*:\s*(.*)")
            if present(status[1]):
                add(entry, "gateway_status", status[1], status[0])
        elif header := rows.take(r"Best Manager\s*:"):
            manager: dict[str, object] = {}
            while field := rows.take(r"(?:MAC Address|Priority)\s*:.*"):
                read_field(manager, _MANAGER, field[0])
            if manager:
                add(entry, "best_manager", manager, header[0])
        elif ports := rows.take(r"Port(\d+):\s+Port(\d+):"):
            add(entry, "ports", _ports(ports, rows, body), ports[0])
        else:
            read_field(entry, _FIELDS, rows.rows.popleft())
    if not entry:
        raise ValueError("Missing MRP ring details")
    return cast(MrpRing, entry)


@register(
    OS.CISCO_IOSXE,
    r"show mrp ring (?P<ring>\d+)",
    doc_template="show mrp ring <ring>",
)
@register(OS.CISCO_IOSXE, "show mrp ring")
class ShowMrpRingParser(BaseParser[ShowMrpRingResult, "ShowMrpRingResultWithNulls"]):
    """Parse show mrp ring."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.REDUNDANCY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMrpRingResult:
        """Read the CLI output."""
        rings: dict[str, MrpRing] = {}
        rows = lines(output, r"show mrp ring(?: \d+)?", aligned=True)
        for header, body in blocks(rows, r"\s*MRP ring (\d+)( not configured)?"):
            if header[2] and body:
                raise ValueError(f"Unexpected unconfigured ring data: {body[0]}")
            entry = MrpRing(configured=False) if header[2] else _ring(body)
            add(rings, header[1], entry, header[0])
        if not rings:
            raise ValueError("Missing MRP rings")
        return {"rings": rings}
