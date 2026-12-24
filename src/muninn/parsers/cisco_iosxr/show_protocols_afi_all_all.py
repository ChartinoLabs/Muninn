"""Parse IOS-XR show protocols afi-all all."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import Lines, check_new, placeholder
from muninn.parsers.cisco_iosxr.show_protocols import (
    Area,
    Protocol,
    Redistribution,
    RoutingProcess,
)
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import (
    AddressFamily,
    AreaId,
    InterfaceName,
    NeighborAddress,
    SchemaDoc,
)
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_protocols_afi_all_all import ResultWithNulls

LevelName = Annotated[str, SchemaDoc("IS-IS level, such as Level-2.")]


class Source(TypedDict):
    """Neighbor update and graceful restart status."""

    state_last_update_received: NotRequired[str]
    nsr_state: NotRequired[str]
    gr_enabled: NotRequired[str]


class Family(TypedDict):
    """BGP distances and optional neighbor table."""

    external_distance: int
    internal_distance: int
    local_distance: int
    routing_information_sources: NotRequired[dict[NeighborAddress, Source]]


class Bgp(TypedDict):
    """BGP restart state and families."""

    non_stop_routing: str
    graceful_restart: NotRequired[str]
    nsr_state: NotRequired[str]
    nsr_not_ready_reason: NotRequired[str]
    address_families: NotRequired[dict[AddressFamily, Family]]


class Ospf(TypedDict):
    """OSPF or OSPFv3 process."""

    router_id: str
    distance: int
    intra_area_distance: NotRequired[int]
    inter_area_distance: NotRequired[int]
    external_nssa_distance: NotRequired[int]
    non_stop_forwarding: NotRequired[str]
    graceful_restart: NotRequired[str]
    redistribution: NotRequired[dict[Protocol, Redistribution]]
    areas: NotRequired[dict[AreaId, Area]]


class Level(TypedDict):
    """IS-IS metric settings for one level."""

    metric_style_generate: NotRequired[str]
    metric_style_accept: NotRequired[str]
    metric: int
    ispf_status: str


class Topology(TypedDict):
    """IS-IS topology and redistribution settings."""

    levels: NotRequired[dict[LevelName, Level]]
    redistributed_protocols: NotRequired[list[str]]
    distance: int
    advertise_passive_interface_prefixes_only: str


class Interface(TypedDict):
    """Operational and configured IS-IS interface status."""

    state: str
    configuration_state: NotRequired[str]


class Isis(TypedDict):
    """IS-IS process, topologies, and interfaces."""

    system_id: str
    instance_id: int
    is_levels: str
    manual_area_addresses: NotRequired[list[str]]
    routing_area_addresses: NotRequired[list[str]]
    non_stop_forwarding: NotRequired[str]
    most_recent_startup_mode: NotRequired[str]
    te_connection_status: NotRequired[str]
    topologies: NotRequired[dict[AddressFamily, Topology]]
    srlb_start: NotRequired[int]
    srlb_end: NotRequired[int]
    srgb: NotRequired[str]
    interfaces: NotRequired[dict[InterfaceName, Interface]]


class Result(TypedDict):
    """Routing protocols keyed by printed name and process or autonomous system."""

    protocols: dict[Protocol, dict[RoutingProcess, Bgp | Ospf | Isis]]


def _family(lines: Lines) -> Family:
    distance = lines.require(r"Distance: external (\d+) internal (\d+) local (\d+)")
    family = Family(
        external_distance=int(distance[1]),
        internal_distance=int(distance[2]),
        local_distance=int(distance[3]),
    )
    if lines.take("Routing Information Sources:"):
        lines.require(r"Neighbor\s+State/Last update received\s+NSR-State\s+GR-Enabled")
        sources: dict[str, Source] = {}
        while row := lines.take(rf"({IPV4_ADDRESS})\s+(.+?)\s+(\S+)\s+(\S+)"):
            check_new(sources, row[1], row[0])
            source: Source = {}
            if not placeholder(row[2]):
                source["state_last_update_received"] = row[2]
            if not placeholder(row[4]):
                source["gr_enabled"] = row[4]
            if not placeholder(row[3]):
                source["nsr_state"] = row[3]
            sources[row[1]] = source
        if sources:
            family["routing_information_sources"] = sources
    return family


def _bgp(lines: Lines) -> Bgp:
    result = Bgp(
        non_stop_routing=lines.require(r"Non-stop routing is (.+)")[1],
    )
    if restart := lines.take(r"Graceful restart is (.+)"):
        result["graceful_restart"] = restart[1]
    if state := lines.take(r"Current BGP NSR state - (.+)"):
        result["nsr_state"] = state[1]
    if reason := lines.take(r"BGP NSR state not ready: (.+)"):
        result["nsr_not_ready_reason"] = reason[1]
    while header := lines.take(r"Address Family (.+):"):
        families = result.setdefault("address_families", {})
        check_new(families, header[1], header[0])
        families[header[1]] = _family(lines)
    return result


def _redistribution(lines: Lines) -> dict[str, Redistribution]:
    sources: dict[str, Redistribution] = {}
    if lines.take("None"):
        return sources
    while lines.line and not re.match(
        r"Area |Routing Protocol |\S+ Router:", lines.line
    ):
        row = lines.require(r"(\S+)(?: ((?!with\b)\S+))?(?: with metric (\d+))?")
        if row[2]:
            processes = sources.setdefault(row[1], {}).setdefault("processes", {})
            check_new(processes, row[2], row[0])
            processes[row[2]] = {"metric": int(row[3])} if row[3] else {}
        else:
            check_new(sources, row[1], row[0])
            sources[row[1]] = {"metric": int(row[3])} if row[3] else {}
    return sources


def _area(lines: Lines) -> Area:
    area: Area = {}
    if te := lines.take(r"MPLS/TE (.+)"):
        area["mpls_te"] = te[1]
    interfaces: list[str] = []
    while row := lines.take(INTERFACE_NAME):
        name = canonical_interface_name(row[0], os=OS.CISCO_IOSXR)
        if name in interfaces:
            raise ValueError(row[0])
        interfaces.append(name)
    if interfaces:
        area["interfaces"] = interfaces
    return area


def _ospf(lines: Lines) -> Ospf:
    result = Ospf(
        router_id=lines.require(rf"Router Id: ({IPV4_ADDRESS})")[1],
        distance=int(lines.require(r"Distance: (\d+)")[1]),
    )
    if distances := lines.take(
        r"Distance: IntraArea (\d+) InterArea (\d+) External/NSSA (\d+)"
    ):
        result.update(
            intra_area_distance=int(distances[1]),
            inter_area_distance=int(distances[2]),
            external_nssa_distance=int(distances[3]),
        )
    if nsf := lines.take(r"Non-Stop Forwarding: (.+)"):
        result["non_stop_forwarding"] = nsf[1]
    if restart := lines.take(r"Graceful Restart: (.+)"):
        result["graceful_restart"] = restart[1]
    if lines.take("Redistribution:"):
        result["redistribution"] = _redistribution(lines)
    while header := lines.take(r"Area (\S+)"):
        areas = result.setdefault("areas", {})
        check_new(areas, header[1], header[0])
        areas[header[1]] = _area(lines)
    return result


def _addresses(lines: Lines) -> list[str]:
    addresses: list[str] = []
    while address := lines.take(r"[\da-fA-F]+(?:\.[\da-fA-F]+)+"):
        if address[0] in addresses:
            raise ValueError(address[0])
        addresses.append(address[0])
    return addresses


def _topology(lines: Lines) -> Topology:
    levels: dict[str, Level] = {}
    while header := lines.take(r"Level-\d+"):
        check_new(levels, header[0], header[0])
        style = lines.take(r"Metric style \(generate/accept\): ([^/]+)/(.+)")
        level = Level(
            metric=int(lines.require(r"Metric: (\d+)")[1]),
            ispf_status=lines.require(r"ISPF status: (.+)")[1],
        )
        if style:
            level.update(metric_style_generate=style[1], metric_style_accept=style[2])
        levels[header[0]] = level
    empty = lines.take("No protocols redistributed")
    distance = lines.require(r"Distance: (\d+)")
    passive = lines.require(r"Advertise Passive Interface Prefixes Only: (.+)")
    topology = Topology(
        distance=int(distance[1]), advertise_passive_interface_prefixes_only=passive[1]
    )
    if levels:
        topology["levels"] = levels
    if empty:
        topology["redistributed_protocols"] = []
    return topology


def _isis_tables(lines: Lines, result: Isis) -> None:
    if lines.take("Topologies supported by IS-IS:"):
        while family := lines.take(
            r"(?!SRLB |SRGB |Routing Protocol |Interfaces supported |\S+ Router:)"
            r"(\S+ .+)"
        ):
            topologies = result.setdefault("topologies", {})
            check_new(topologies, family[1], family[0])
            topologies[family[1]] = _topology(lines)
    if block := lines.take(r"SRLB allocated: (\d+) - (\d+)"):
        result.update(srlb_start=int(block[1]), srlb_end=int(block[2]))
    if srgb := lines.take(r"SRGB (.+)"):
        result["srgb"] = srgb[1]
    if lines.take("Interfaces supported by IS-IS:"):
        while row := lines.take(
            rf"({INTERFACE_NAME}) is ([^(]+?)(?: \((.+) in configuration\))?"
        ):
            interfaces = result.setdefault("interfaces", {})
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXR)
            check_new(interfaces, name, row[0])
            entry = Interface(state=row[2])
            if row[3]:
                entry["configuration_state"] = row[3]
            interfaces[name] = entry


def _isis(lines: Lines) -> Isis:
    result = Isis(
        system_id=lines.require(r"System Id: (\S+)")[1],
        instance_id=int(lines.require(r"Instance Id: (\d+)")[1]),
        is_levels=lines.require(r"IS Levels: (.+)")[1],
    )
    if lines.take(r"Manual area address\(es\):") and (manual := _addresses(lines)):
        result["manual_area_addresses"] = manual
    if lines.take(r"Routing for area address\(es\):") and (
        routing := _addresses(lines)
    ):
        result["routing_area_addresses"] = routing
    if nsf := lines.take(r"Non-stop forwarding: (.+)"):
        result["non_stop_forwarding"] = nsf[1]
    if startup := lines.take(r"Most recent startup mode: (.+)"):
        result["most_recent_startup_mode"] = startup[1]
    if te := lines.take(r"TE connection status: (.+)"):
        result["te_connection_status"] = te[1]
    _isis_tables(lines, result)
    return result


@register(OS.CISCO_IOSXR, "show protocols afi-all all")
class ShowProtocolsAfiAllAllParser(BaseParser[Result, "ResultWithNulls"]):
    """Read BGP, OSPF, OSPFv3, and IS-IS routing information."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Read the process heading before consuming each protocol section."""
        lines = Lines(output)
        result = Result(protocols={})
        while lines.line:
            header = lines.require(
                r'Routing Protocol "?(\S+) ([^"\s]+)"?|(\S+) Router: (\S+)'
            )
            name = header[1] or header[3]
            process = header[2] or header[4]
            processes = result["protocols"].setdefault(name, {})
            check_new(processes, process, header[0])
            if header[3]:
                processes[process] = _isis(lines)
            elif lines.line.startswith("Router Id:"):
                processes[process] = _ospf(lines)
            else:
                processes[process] = _bgp(lines)
        if not result["protocols"]:
            raise ValueError("Missing routing protocols")
        return result
