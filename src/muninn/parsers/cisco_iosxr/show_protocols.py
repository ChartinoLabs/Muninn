"""Parse IOS-XR show protocols."""

import re
from ipaddress import ip_address, ip_interface
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import (
    AddressFamily,
    AreaId,
    NeighborAddress,
    OspfProcessId,
    SchemaDoc,
    VrfName,
)
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import aligned_cells, placeholder

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_protocols import ProtocolsWithNulls

RoutingProcess = Annotated[
    str, SchemaDoc("Routing process ID or autonomous system number.")
]
Protocol = Annotated[str, SchemaDoc("Routing protocol name.")]
AsNumber = Annotated[str, SchemaDoc("BGP autonomous system number.")]


class SourceDetails(TypedDict, total=False):
    """Individual columns of the extended BGP source table."""

    state_last_update_received: str
    nsr_state: str
    gr_enabled: bool


class Family(TypedDict, total=False):
    """BGP address family."""

    external_distance: int
    internal_distance: int
    local_distance: int
    sourced_networks: list[str]
    source_details: dict[NeighborAddress, SourceDetails]
    routing_information_sources: dict[
        NeighborAddress,
        Annotated[
            str, SchemaDoc("Neighbor state or time of the last update received.")
        ],
    ]


class Bgp(TypedDict, total=False):
    """BGP process status."""

    non_stop_routing: str
    graceful_restart: str
    nsr_state: str
    nsr_not_ready_reason: str
    address_families: dict[AddressFamily, Family]


class Area(TypedDict, total=False):
    """OSPF area membership."""

    mpls_te: str
    interfaces: list[str]


class Metric(TypedDict, total=False):
    """Metric of a redistributed process."""

    metric: int


class Redistribution(Metric, total=False):
    """Redistribution source and metric."""

    processes: dict[RoutingProcess, Metric]


class Ospf(TypedDict, total=False):
    """OSPF process settings."""

    router_id: str
    distance: int
    intra_area_distance: int
    inter_area_distance: int
    external_nssa_distance: int
    non_stop_forwarding: str
    redistribution: dict[Protocol, Redistribution]
    areas: dict[AreaId, Area]


class RoutingTable(TypedDict, total=False):
    """Routing protocols by process identifier."""

    bgp: dict[AsNumber, Bgp]
    ospf: dict[OspfProcessId, Ospf]


class Protocols(RoutingTable, total=False):
    """Routing protocols with optional VRF scope."""

    vrfs: dict[VrfName, RoutingTable]


_SOURCES = "Routing Information Sources:"
_EXTENDED = "Neighbor State/Last update received NSR-State GR-Enabled"


def _source_columns(header: str, line: str, values: str) -> tuple[str, str, str]:
    state_at, nsr_at, gr_at = (
        header.index(name) for name in ("State/", "NSR-State", "GR-Enabled")
    )
    # GR values are indented under their heading. A long NSR state can
    # extend past the first letter of the heading.
    if match := re.search(r"\S+$", line):
        gr_at = max(gr_at, match.start())
    neighbor, state, nsr, gr = aligned_cells(line, state_at, nsr_at, gr_at)
    if neighbor == line.split()[0] and "  " not in state and "  " not in nsr:
        return state, nsr, gr
    # Wrapped addresses and compact rows can shift all three columns.
    columns = values.rsplit(maxsplit=2)
    if len(columns) == 3:
        return columns[0], columns[1], columns[2]
    return values, "", ""


def _source(family: Family, line: str, header: str) -> None:
    neighbor, *values = line.split(maxsplit=1)
    try:
        ip_address(neighbor.partition("%")[0])
    except ValueError:
        return
    sources = family["routing_information_sources"]
    if not values or neighbor in sources:
        raise ValueError(f"Invalid or duplicate BGP source: {line}")
    # Preserve the complete string returned by the original parser.
    sources[neighbor] = values[0]
    if header == _SOURCES:
        return
    state, nsr, gr = _source_columns(header, line, values[0])
    details: SourceDetails = {}
    if state and not placeholder(state):
        details["state_last_update_received"] = state
    if nsr and not placeholder(nsr):
        details["nsr_state"] = nsr
    if gr and not placeholder(gr):
        if gr not in {"Yes", "No"}:
            raise ValueError(line)
        details["gr_enabled"] = gr == "Yes"
    family.setdefault("source_details", {})[neighbor] = details


def _family(line: str, family: Family, section: str) -> None:
    if line.startswith("Distance: "):
        m = re.fullmatch(r"Distance: external (\d+) internal (\d+) local (\d+)", line)
        if not m:
            raise ValueError(f"Invalid BGP distances: {line}")
        family.update(
            external_distance=int(m[1]),
            internal_distance=int(m[2]),
            local_distance=int(m[3]),
        )
    elif section == "Sourced Networks:" and "/" in line.split()[0]:
        try:
            ip_interface(line.split()[0])
        except ValueError:
            if re.match(r"[\da-fA-F:.]+/", line):
                raise
            return
        family["sourced_networks"].append(line)
    elif section == _SOURCES or " ".join(section.split()) == _EXTENDED:
        _source(family, line, section)


def _family_line(line: str, family: Family, section: str) -> str:
    if line == "Sourced Networks:":
        family.setdefault("sourced_networks", [])
    elif line == _SOURCES:
        family.setdefault("routing_information_sources", {})
    elif section == _SOURCES and " ".join(line.split()) == _EXTENDED:
        return line
    elif not line.endswith(":") or "::" in line:
        _family(line, family, section)
        return section
    return line


def _bgp(lines: list[str]) -> Bgp:
    result: Bgp = {}
    family: Family | None = None
    section = ""
    for raw in lines:
        line = raw.strip()
        if line.startswith("Non-stop routing is "):
            result["non_stop_routing"] = line.removeprefix("Non-stop routing is ")
        elif line.startswith("Graceful restart is "):
            result["graceful_restart"] = line.removeprefix("Graceful restart is ")
        elif line.startswith("Current BGP NSR state - "):
            result["nsr_state"] = line.removeprefix("Current BGP NSR state - ")
        elif line.startswith("BGP NSR state not ready: "):
            result["nsr_not_ready_reason"] = line.partition(": ")[2]
        elif m := re.fullmatch(r"Address Family (.+):", line):
            families = result.setdefault("address_families", {})
            family = families.setdefault(m[1], {})
            section = ""
        elif line.startswith("Address Family "):
            raise ValueError(f"Malformed address family: {line}")
        elif family is not None and line:
            section = _family_line(line, family, section)
    return result


def _ospf_field(line: str, result: Ospf) -> None:
    if line.startswith("Router Id: "):
        result["router_id"] = line.partition(": ")[2]
    elif line.startswith("Non-Stop Forwarding: "):
        result["non_stop_forwarding"] = line.partition(": ")[2]
    elif m := re.fullmatch(
        r"Distance: IntraArea (\d+) InterArea (\d+) External/NSSA (\d+)", line
    ):
        result.update(
            intra_area_distance=int(m[1]),
            inter_area_distance=int(m[2]),
            external_nssa_distance=int(m[3]),
        )
    elif line.startswith("Distance: "):
        result["distance"] = int(line.partition(": ")[2])


def _redistribute(line: str, sources: dict[str, Redistribution]) -> None:
    m = re.fullmatch(
        r"([a-zA-Z][\w-]*)(?: ((?!with\b)\S+))?(?: with metric (\d+))?", line
    )
    if not m and "with metric" not in line:
        return
    if not m:
        raise ValueError(f"Invalid redistribution source: {line}")
    source = sources.setdefault(m[1], {})
    metric: Metric
    if m[2]:
        processes = source.setdefault("processes", {})
        if m[2] in processes:
            raise ValueError(f"Duplicate redistribution process: {line}")
        metric = processes[m[2]] = {}
    else:
        metric = source
    if m[3]:
        metric["metric"] = int(m[3])


def _ospf(lines: list[str]) -> Ospf:
    result: Ospf = {}
    area: Area | None = None
    redistribution_indent = None
    for raw in lines:
        line = raw.strip()
        indent = len(raw) - len(raw.lstrip())
        if m := re.fullmatch(r"Area (\S+)", line):
            areas = result.setdefault("areas", {})
            area = areas.setdefault(m[1], {})
        elif line.startswith("Area "):
            raise ValueError(f"Invalid OSPF area: {line}")
        elif area is None:
            if line == "Redistribution:":
                redistribution_indent = indent
                result.setdefault("redistribution", {})
            elif redistribution_indent is not None and indent > redistribution_indent:
                _redistribute(line, result["redistribution"])
            else:
                _ospf_field(line, result)
        elif line.startswith("MPLS/TE "):
            area["mpls_te"] = line.removeprefix("MPLS/TE ")
        elif INTERFACE_NAME_RE.fullmatch(line):
            area.setdefault("interfaces", []).append(
                canonical_interface_name(line, os=OS.CISCO_IOSXR)
            )
    return result


def _process(protocol: str, process: str, body: str, table: RoutingTable) -> None:
    if protocol == "BGP":
        # A long IPv6 neighbor can occupy the entire first line of the row.
        body = re.sub(
            r"(?m)^([ \t]*[\da-fA-F]*:[\da-fA-F:]+(?:%\S+)?)[ \t]*\r?\n[ \t]+",
            r"\1 ",
            body,
        )
        bgp = table.setdefault("bgp", {})
        if process in bgp or not (entry := _bgp(body.splitlines())):
            raise ValueError(f"Empty or duplicate BGP process {process}")
        bgp[process] = entry
    else:
        ospf = table.setdefault("ospf", {})
        if process in ospf or not (instance := _ospf(body.splitlines())):
            raise ValueError(f"Empty or duplicate OSPF process {process}")
        ospf[process] = instance


@register(
    OS.CISCO_IOSXR,
    r"show protocols(?: (?P<protocol>bgp|ospf))?",
    doc_template="show protocols [<protocol>]",
)
class ShowProtocolsParser(BaseParser[Protocols, "ProtocolsWithNulls"]):
    """Parse show protocols."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Protocols:
        """Read IOS-XR protocols output."""
        result: Protocols = {}
        blocks = re.split(r"(?m)^[ \t]*Routing Protocol[ \t]+([^\r\n]*)", output)
        for header, body in zip(blocks[1::2], blocks[2::2], strict=True):
            match = re.fullmatch(
                r"(BGP|OSPF)\s+(\S+)(?:\s+VRF[: ]+(.+))?",
                header.replace('"', "").replace(",", "").strip(),
            )
            if not match:
                continue
            protocol, process, vrf = match.groups()
            table: RoutingTable = result
            if vrf:
                table = result.setdefault("vrfs", {}).setdefault(vrf, {})
            _process(protocol, process, body, table)
        if not result:
            raise ValueError("No routing protocol information")
        return result
