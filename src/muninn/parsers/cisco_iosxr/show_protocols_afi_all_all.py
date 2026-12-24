"""Parse IOS-XR show protocols afi-all all."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    TypedDict,
    cast,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import Lines, check_new, placeholder
from muninn.parsers.cisco_iosxr._isis_overload import OverloadBit, overload_detail
from muninn.parsers.cisco_iosxr._protocols_rip_eigrp import (
    Eigrp,
    Rip,
    read_eigrp,
    read_interfaces,
    read_rip,
)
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
LspLevel = Annotated[str, SchemaDoc("IS-IS level, such as level-2.")]


class Source(TypedDict):
    """Neighbor update and graceful restart status."""

    state_last_update_received: NotRequired[str]
    nsr_state: NotRequired[str]
    gr_enabled: NotRequired[str]


class Family(TypedDict):
    """BGP distances, sourced networks and optional neighbor table."""

    external_distance: int
    internal_distance: int
    local_distance: int
    sourced_networks: NotRequired[list[str]]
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
    ispf_status: NotRequired[str]
    te_status: NotRequired[str]


class Topology(TypedDict):
    """IS-IS topology and redistribution settings."""

    rib_status: NotRequired[str]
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
    hostname: NotRequired[str]
    instance_id: NotRequired[int]
    multi_instance_id: NotRequired[int]
    is_levels: str
    manual_area_addresses: NotRequired[list[str]]
    routing_area_addresses: NotRequired[list[str]]
    job_id: NotRequired[int]
    pid: NotRequired[int]
    respawn_count: NotRequired[int]
    started: NotRequired[str]
    null0_ready: NotRequired[str]
    lsp_mtu: NotRequired[int]
    lsp_full: NotRequired[dict[LspLevel, str]]
    non_stop_forwarding: NotRequired[str]
    most_recent_startup_mode: NotRequired[str]
    te_connection_status: NotRequired[str]
    xtc_connection_status: NotRequired[str]
    overload_bit: NotRequired[str]
    overload_bit_levels: NotRequired[dict[LevelName, OverloadBit]]
    maximum_metric: NotRequired[str]
    topologies: NotRequired[dict[AddressFamily, Topology]]
    srlb_start: NotRequired[int]
    srlb_end: NotRequired[int]
    srgb: NotRequired[str]
    srgb_start: NotRequired[int]
    srgb_end: NotRequired[int]
    interfaces: NotRequired[dict[InterfaceName, Interface]]


class Result(TypedDict):
    """Protocols keyed by printed name and process, and RIP, which prints no process."""

    protocols: NotRequired[
        dict[Protocol, dict[RoutingProcess, Bgp | Ospf | Isis | Eigrp]]
    ]
    rip: NotRequired[Rip]


_NEIGHBOR = rf"{IPV4_ADDRESS}|[\da-fA-F]*:[\da-fA-F:.]+"
_NO_EIGRP_FAMILY = (
    r"% IPv[46]-EIGRP: Address family not configured in VRF \S+ of EIGRP \S+\."
)
# The start of the section after the current one.
_NEXT_SECTION = r"Routing Protocol\b|\S+ Router:|% "


def _networks(lines: Lines) -> list[str]:
    networks: list[str] = []
    while network := lines.take(r"[\da-fA-F:.]+/\d+.*"):
        if network[0] in networks:
            raise ValueError(network[0])
        networks.append(network[0])
    return networks


def _family(lines: Lines) -> Family:
    distance = lines.require(r"Distance: external (\d+) internal (\d+) local (\d+)")
    family = Family(
        external_distance=int(distance[1]),
        internal_distance=int(distance[2]),
        local_distance=int(distance[3]),
    )
    if lines.take("Sourced Networks:") and (networks := _networks(lines)):
        family["sourced_networks"] = networks
    if lines.take("Routing Information Sources:"):
        lines.require(r"Neighbor\s+State/Last update received\s+NSR-State\s+GR-Enabled")
        sources: dict[str, Source] = {}
        while row := lines.take(rf"({_NEIGHBOR})\s+(.+?)\s+(\S+)\s+(\S+)"):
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
    while lines.line and not re.match(rf"Area |{_NEXT_SECTION}", lines.line):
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
    if interfaces := read_interfaces(lines):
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


def _level(lines: Lines) -> Level:
    style = lines.take(r"Metric style \(generate/accept\): ([^/]+)/(.+)")
    level = Level(metric=int(lines.require(r"Metric: (\d+)")[1]))
    if style:
        level.update(metric_style_generate=style[1], metric_style_accept=style[2])
    if ispf := lines.take(r"ISPF status: (.+)"):
        level["ispf_status"] = ispf[1]
    if te := lines.take(r"TE (.+)"):
        level["te_status"] = te[1]
    return level


def _topology(lines: Lines) -> Topology:
    rib = lines.take(r"Rib (.+)")
    levels: dict[str, Level] = {}
    while header := lines.take(r"Level-\d+"):
        check_new(levels, header[0], header[0])
        levels[header[0]] = _level(lines)
    empty = lines.take("No protocols redistributed")
    distance = lines.require(r"Distance: (\d+)")
    passive = lines.require(r"Advertise Passive Interface Prefixes Only: (.+)")
    topology = Topology(
        distance=int(distance[1]), advertise_passive_interface_prefixes_only=passive[1]
    )
    if rib:
        topology["rib_status"] = rib[1]
    if levels:
        topology["levels"] = levels
    if empty:
        topology["redistributed_protocols"] = []
    return topology


def _isis_tables(lines: Lines, result: Isis) -> None:
    if lines.take("Topologies supported by IS-IS:"):
        while family := lines.take(
            rf"(?!SRLB |SRGB |Interfaces supported |{_NEXT_SECTION})"
            r"(\S+ .+)"
        ):
            topologies = result.setdefault("topologies", {})
            check_new(topologies, family[1], family[0])
            topologies[family[1]] = _topology(lines)
    lines.take("SR-MPLS:")
    if block := lines.take(r"SRLB allocated: (\d+) - (\d+)"):
        result.update(srlb_start=int(block[1]), srlb_end=int(block[2]))
    if block := lines.take(r"SRGB allocated: (\d+) - (\d+)"):
        result.update(srgb_start=int(block[1]), srgb_end=int(block[2]))
    elif srgb := lines.take(r"SRGB (.+)"):
        result["srgb"] = srgb[1]
    if lines.take(r"Interfaces supported by IS-IS(?: \S+)?:"):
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


_ISIS_NUMBERS = {
    "Instance Id": "instance_id",
    "Multi-Instance Id": "multi_instance_id",
    "Job Id": "job_id",
    "PID": "pid",
    "Respawn count": "respawn_count",
    "LSP MTU": "lsp_mtu",
}
_ISIS_TEXT = {
    "System Id": "system_id",
    "Hostname": "hostname",
    "IS Levels": "is_levels",
    "Started": "started",
    "Null0 ready": "null0_ready",
    "Non-stop forwarding": "non_stop_forwarding",
    "Most recent startup mode": "most_recent_startup_mode",
    "TE connection status": "te_connection_status",
    "XTC connection status": "xtc_connection_status",
    "Overload Bit": "overload_bit",
    "Maximum Metric": "maximum_metric",
}
_ISIS_ADDRESSES = {
    "Manual area address(es)": "manual_area_addresses",
    "Routing for area address(es)": "routing_area_addresses",
}


def _isis_property(lines: Lines) -> tuple[str, object] | None:
    """Read one labelled value; releases print different labels."""
    label = lines.line.partition(":")[0]
    prefix = re.escape(label)
    if field := _ISIS_NUMBERS.get(label):
        return field, int(lines.require(rf"{prefix}: (\d+)")[1])
    if field := _ISIS_TEXT.get(label):
        return field, lines.require(rf"{prefix}: (.+)")[1]
    if field := _ISIS_ADDRESSES.get(label):
        lines.require(rf"{prefix}:")
        return field, _addresses(lines)
    if label.startswith("Overload Bit Level-"):
        levels: dict[str, OverloadBit] = {}
        while level := lines.take(r"Overload Bit (Level-\d+): (.+)"):
            check_new(levels, level[1], level[0])
            entry = levels[level[1]] = OverloadBit(status=level[2])
            while overload_detail(entry, lines.line):
                lines.take(".+")
        return "overload_bit_levels", levels
    if label == "LSP Full":
        full = lines.require(r"LSP Full: (level-\d: \S+(?:, level-\d: \S+)*)")[1]
        return "lsp_full", dict(pair.split(": ") for pair in full.split(", "))
    return None


def _isis(lines: Lines) -> Isis:
    fields: dict[str, object] = {}
    line = lines.line
    while item := _isis_property(lines):
        check_new(fields, item[0], line)
        if item[1] != []:
            fields[item[0]] = item[1]
        line = lines.line
    if not {"system_id", "is_levels"} <= fields.keys():
        raise ValueError(lines.line or "Missing IS-IS system ID or levels")
    result = cast(Isis, fields)
    _isis_tables(lines, result)
    return result


def _process(lines: Lines, header: re.Match[str]) -> Bgp | Ospf | Isis | Eigrp:
    if header["isis"]:
        return _isis(lines)
    if header["eigrp"]:
        return read_eigrp(lines)
    if lines.line.startswith("Router Id:"):
        return _ospf(lines)
    return _bgp(lines)


_PROCESS = (
    r'Routing Protocol "?(?P<name>[^\s:]+) (?P<id>[^"\s]+)"?'
    r"|Routing Protocol: (?P<eigrp>EIGRP), instance (?P<instance>\S+)"
    r"|(?P<isis>\S+) Router: (?P<router>\S+)"
)


@register(OS.CISCO_IOSXR, "show protocols afi-all all")
class ShowProtocolsAfiAllAllParser(BaseParser[Result, "ResultWithNulls"]):
    """Read BGP, RIP, IS-IS, OSPF, EIGRP, and OSPFv3 routing information."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Read the process heading before consuming each protocol section."""
        lines = Lines(output)
        result = Result()
        while lines.line:
            if lines.take(_NO_EIGRP_FAMILY):
                continue
            if rip := lines.take("Routing Protocol RIP"):
                check_new(result, "rip", rip[0])
                result["rip"] = read_rip(lines)
                continue
            header = lines.require(_PROCESS)
            name = header["name"] or header["eigrp"] or header["isis"]
            process = header["id"] or header["instance"] or header["router"]
            processes = result.setdefault("protocols", {}).setdefault(name, {})
            check_new(processes, process, header[0])
            processes[process] = _process(lines, header)
        if not result:
            raise ValueError("Missing routing protocols")
        return result
