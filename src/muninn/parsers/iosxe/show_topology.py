"""Parse IOS-XE show topology summaries and detail reports."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName, SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._columns import NUMBER, is_unset, output_lines
from ._routing import add, blocks, interface

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_topology import ShowTopologyResultWithNulls

TopologyName = Annotated[str, SchemaDoc("Topology name within an address family.")]


class AssociatedInterface(TypedDict, total=False):
    """Operational state and direction on this topology."""

    operation_state: str
    direction: str


class ReplicationSource(TypedDict):
    """One route replication rule, with its optional source qualifiers."""

    vrf: NotRequired[str]
    address_family: str
    topology: NotRequired[str]
    protocol: NotRequired[str]
    process_id: NotRequired[str]
    route_map: NotRequired[str]
    status: NotRequired[str]


class RouteReplication(TypedDict):
    """Replication state and source rules in CLI order."""

    state: NotRequired[str]
    sources: list[ReplicationSource]


class TopologyReference(TypedDict):
    """Topology used for forwarding."""

    address_family: str
    name: str


class Topology(TypedDict, total=False):
    """Topology state and any additional fields in detailed output."""

    state: str
    private_internal_vrf: bool
    cef_forwarding: str
    fallback: str
    event_queue: str
    events: str
    internal_lock_count: int
    multicast_multi_topology_mode: str
    all_interfaces: str
    route_limit: int
    route_warning_percent: int
    route_warning_limit: int
    use_topology: TopologyReference
    used_by_topologies: dict[AddressFamily, list[str]]
    route_replication: RouteReplication
    interfaces: dict[InterfaceName, AssociatedInterface]
    total_user_lock_count: int
    being_deleted: bool


class FamilyEntry(TypedDict):
    """Topologies belonging to one address family."""

    topologies: dict[TopologyName, Topology]


class VrfEntry(TypedDict):
    """Address families in the associated VPN VRF."""

    address_families: dict[AddressFamily, FamilyEntry]


class ShowTopologyResult(TypedDict):
    """Routing topologies grouped by VRF and address family."""

    vrfs: dict[VrfName, VrfEntry]


_SUMMARY = "Topology Address Family Associated VRF State"
_ROW = re.compile(r"(\S+)\s+(ipv[46](?: multicast)?+)\s+(\S+)(?:\s+(.+))?")
_HEADING = re.compile(r"Topology:\s+(\S+)")
_INTERFACE = re.compile(r"([^,\s]+),\s+operation state:\s*([^,]*)(?:,\s*(.*))?")
_REFERENCE = re.compile(r"(ipv[46](?: multicast)?) topology (\S+)")
_SOURCE = re.compile(
    r"from (?:vrf (?P<vrf>\S+) )?(?P<address_family>unicast) "
    r"(?:topology (?P<topology>\S+) )?(?P<protocol>(?!topology\b)\S+)"
    r"(?: (?!route-map\b)(?P<process_id>(?i:not set)|[^()\s]+))?"
    r"(?: route-map (?P<route_map>\S+))?(?: \((?P<status>.+)\))?"
)
_FLAGS = {
    "Topology is in a private internal VRF.": "private_internal_vrf",
    "Topology is being deleted": "being_deleted",
}
_FIELDS = (
    re.compile(r"Topology state is (?P<state>.+)"),
    re.compile(r"Topology CEF forwarding is (?P<cef_forwarding>.+)"),
    re.compile(r"Topology fallback is (?P<fallback>.+)"),
    re.compile(
        r"Event queue is (?P<event_queue>.+), topology has events\((?P<events>[^)]+)\)"
    ),
    re.compile(rf"Topology internal lock count = (?P<internal_lock_count>{NUMBER})"),
    re.compile(
        r"Multicast multi-topology mode is (?P<multicast_multi_topology_mode>.+)\."
    ),
    re.compile(r"Topology is (?P<all_interfaces>.+) on all interfaces"),
    re.compile(
        rf"Topology maximum route limit (?P<route_limit>{NUMBER}), "
        rf"warning limit (?P<route_warning_percent>{NUMBER})% "
        rf"\((?P<route_warning_limit>{NUMBER})\)"
    ),
    re.compile(rf"Topology total user lock count: (?P<total_user_lock_count>{NUMBER})"),
)
_COUNTERS = {
    "internal_lock_count",
    "total_user_lock_count",
    "route_limit",
    "route_warning_percent",
    "route_warning_limit",
}


def _interfaces(rows: deque[str]) -> dict[str, AssociatedInterface]:
    interfaces: dict[str, AssociatedInterface] = {}
    while rows:
        if (
            len(rows) > 1
            and rows[0].endswith(",")
            and rows[1].startswith("operation state:")
        ):
            name = rows.popleft()
            rows[0] = name + " " + rows[0]
        if not (match := _INTERFACE.fullmatch(rows[0])):
            break
        name, state, direction = match.groups("")
        if is_unset(name):
            raise ValueError(f"Missing interface name: {rows[0]}")
        entry = AssociatedInterface()
        if not is_unset(state):
            entry["operation_state"] = state
        if not is_unset(direction):
            entry["direction"] = direction
        add(interfaces, interface(name), entry, rows.popleft())
    return interfaces


def _replication(state: str, rows: deque[str]) -> RouteReplication:
    sources: list[ReplicationSource] = []
    while rows and (match := _SOURCE.fullmatch(rows[0])):
        fields = {k: v for k, v in match.groupdict("").items() if not is_unset(v)}
        if fields in sources:
            raise ValueError(f"Duplicate replication source: {rows[0]}")
        sources.append(cast(ReplicationSource, fields))
        rows.popleft()
    result = RouteReplication(sources=sources)
    if not is_unset(state):
        result["state"] = state
    return result


def _used_by(rows: deque[str]) -> dict[str, list[str]]:
    families: dict[str, list[str]] = {}
    while rows and (match := _REFERENCE.fullmatch(rows[0])):
        names = families.setdefault(match[1], [])
        if match[2] in names:
            raise ValueError(f"Duplicate topology reference: {rows[0]}")
        names.append(match[2])
        rows.popleft()
    return families


def _fields(line: str, rows: deque[str]) -> dict[str, object]:
    if line in _FLAGS:
        return {_FLAGS[line]: True}
    if line == "Associated interfaces:":
        return {"interfaces": _interfaces(rows)}
    if replication := re.fullmatch(r"Route Replication (.+):", line):
        return {"route_replication": _replication(replication[1], rows)}
    if line == "Used by topologies:":
        return {"used_by_topologies": _used_by(rows)}
    if line.startswith("Use topology: ") and (
        ref := _REFERENCE.fullmatch(line.removeprefix("Use topology: "))
    ):
        return {"use_topology": TopologyReference(address_family=ref[1], name=ref[2])}
    for pattern in _FIELDS:
        if match := pattern.fullmatch(line):
            return match.groupdict()
    raise ValueError(f"Unexpected topology row: {line}")


def _detail(rows: deque[str]) -> Topology:
    values: dict[str, object] = {}
    seen: set[str] = set()
    while rows:
        line = rows.popleft()
        for key, value in _fields(line, rows).items():
            if key in seen:
                raise ValueError(f"Duplicate topology field: {line}")
            seen.add(key)
            if isinstance(value, str):
                if is_unset(value):
                    continue
                if key in _COUNTERS:
                    value = int(value)
            values[key] = value
    return cast(Topology, values)


def _store(
    vrfs: dict[str, VrfEntry],
    vrf: str,
    family: str,
    name: str,
    entry: Topology,
    line: str,
) -> None:
    if any(is_unset(key) for key in (vrf, family, name)):
        raise ValueError(f"Missing topology identifier: {line}")
    families = vrfs.setdefault(vrf, VrfEntry(address_families={}))["address_families"]
    topologies = families.setdefault(family, FamilyEntry(topologies={}))["topologies"]
    add(topologies, name, entry, line)


def _summary_line(line: str, remaining: deque[str], family_at: int) -> str:
    if len(line) >= family_at and re.fullmatch(r"\S+", line):
        if remaining and re.match(r"\s*ipv[46]\s", remaining[0]):
            return line + " " + remaining.popleft().strip()
    if (
        line[family_at:].startswith(("ipv4", "ipv6"))
        and not line[family_at - 1].isspace()
    ):
        return line[:family_at] + " " + line[family_at:]
    return line


def _summary(rows: list[str]) -> dict[str, VrfEntry]:
    vrfs: dict[str, VrfEntry] = {}
    family_at = rows[0].index("Address")
    state_at = rows[0].index("State")
    vrf_width = state_at - rows[0].index("Associated")
    remaining = deque(rows[1:])
    while remaining:
        line = _summary_line(remaining.popleft(), remaining, family_at)
        if not (match := _ROW.fullmatch(line.strip())):
            raise ValueError(f"Invalid topology summary: {line}")
        name, family, vrf, state = match.groups("")
        if match.start(3) - match.end(2) >= vrf_width:
            raise ValueError(f"Missing topology VRF: {line}")
        if len(vrf) >= vrf_width and not state:
            if remaining and remaining[0].startswith(" " * state_at):
                state = remaining.popleft().strip()
            else:
                vrf, state = vrf[:vrf_width], vrf[vrf_width:]
        entry = Topology()
        if not is_unset(state):
            entry["state"] = state
        _store(vrfs, vrf, family, name, entry, line)
    return vrfs


def _identifier(rows: deque[str], pattern: str, heading: str) -> str:
    if not rows:
        raise ValueError(f"Incomplete topology: {heading}")
    line = rows.popleft()
    if not (match := re.fullmatch(pattern, line)) or is_unset(match[1]):
        raise ValueError(f"Invalid topology identifier: {line}")
    return match[1]


def _details(rows: list[str]) -> dict[str, VrfEntry]:
    vrfs: dict[str, VrfEntry] = {}
    for heading, body in blocks(rows, _HEADING):
        remaining = deque(body)
        family = _identifier(remaining, r"Address-family: (.+)", heading[0])
        vrf = _identifier(remaining, r"Associated VPN VRF is (\S+)", heading[0])
        _store(vrfs, vrf, family, heading[1], _detail(remaining), heading[0])
    return vrfs


@register(
    OS.CISCO_IOSXE,
    r"show topology detail(?: vrf (?P<vrf>[^\s|]+))? "
    r"(?P<address_family>ipv[46])(?: multicast)? topo (?P<topology>[^\s|]+)",
    doc_template=(
        "show topology detail [vrf <vrf>] <address-family> [multicast] topo <topology>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show topology detail(?: vrf (?P<vrf>[^\s|]+))? "
    r"(?P<address_family>ipv[46])(?: multicast)? all",
    doc_template="show topology detail [vrf <vrf>] <address-family> [multicast] all",
)
@register(
    OS.CISCO_IOSXE,
    r"show topology detail vrf (?P<vrf>[^\s|]+) all",
    doc_template="show topology detail vrf <vrf> all",
)
@register(OS.CISCO_IOSXE, "show topology detail all")
@register(OS.CISCO_IOSXE, "show topology")
class ShowTopologyParser(BaseParser[ShowTopologyResult, "ShowTopologyResultWithNulls"]):
    """Parse IOS-XE topology reports with any VRF or address family filter."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowTopologyResult:
        """Read either the state table or repeated topology sections."""
        rows = output_lines(output, r"topology(?: detail .+)?")
        if rows and " ".join(rows[0].split()) == _SUMMARY:
            vrfs = _summary(rows)
        else:
            vrfs = _details([line.strip() for line in rows])
        if not vrfs:
            raise ValueError("Missing topology entries")
        return {"vrfs": vrfs}
