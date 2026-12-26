"""Multicast routes and route totals shared by NX-OS routing tables."""

import re
from typing import Annotated, NotRequired, TypedDict, cast

from muninn.parsers.nxos._multicast import (
    COUNT,
    blocks,
    insert,
    interface,
    present,
    vrf_blocks,
)
from muninn.parsers.nxos._routing import row_fields
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.schema import InterfaceName, Prefix, SchemaDoc

Source = Annotated[str, SchemaDoc("Source prefix or * for all sources.")]
RouteKind = Annotated[str, SchemaDoc("Route type, such as (*,G) or (S,G).")]


class RouteTotals(TypedDict):
    """Printed totals for one routing table."""

    total_routes: NotRequired[int]
    routes_by_type: dict[RouteKind, int]


class OutgoingInterface(TypedDict):
    """Outgoing interface uptime, protocols, and optional annotation."""

    uptime: NotRequired[str]
    protocols: NotRequired[list[str]]
    flag: NotRequired[str]


class Outgoing(TypedDict, total=False):
    """Fields under an outgoing interface list."""

    outgoing_interface_count: int
    outgoing_interfaces: dict[InterfaceName, OutgoingInterface]
    outgoing_interface_flag: str


class _Incoming(TypedDict, total=False):
    """Route uptime and incoming interface state."""

    uptime: str
    incoming_interface: str
    incoming_interface_flags: str


class Forwarding(_Incoming, Outgoing, total=False):
    """Forwarding state common to ordinary and detailed routes."""

    mode: str


class Route(Forwarding):
    """Multicast route with its upstream neighbor and downstream interfaces."""

    protocols: NotRequired[list[str]]
    rpf_neighbor: NotRequired[str]
    router_id: NotRequired[str]


class RouteTable(TypedDict):
    """Group and source prefixes within a VRF."""

    routes: dict[Prefix, dict[Source, Route]]


ROUTE = re.compile(
    r"\((?P<source>\*|[\da-fA-F.:]+/\d+),\s*(?P<group>[\da-fA-F.:]+/\d+)\),"
    r"\s*(?:(?P<mode>[^,]+),\s*)?uptime: (?P<uptime>[^,]+), (?P<protocols>.+)"
)
_INCOMING = re.compile(
    r"Incoming interface: ([^,\s]+), RPF nbr: ([^,\s]+)"
    r"(?:\s*,\s*([^\s,]+)(?: \(Router-Id: ([^)]+)\))?)?"
)
_OUTGOING = re.compile(
    rf"Outgoing interface list: \(count: ({COUNT})\)(?: \(([^)]+)\))?"
)
_OIF = re.compile(rf"({INTERFACE_NAME}), uptime: (\S+), ([^()]+?)(?:, \(([^)]+)\))?")


def totals(rows: list[str]) -> RouteTotals:
    """Read totals without deriving any counts from the displayed routes."""
    if not rows or not (
        total := re.fullmatch(rf"Total number of routes: ({COUNT})", rows[0])
    ):
        raise ValueError(f"Missing multicast route total: {rows[:1]}")
    counts: dict[str, int] = {}
    for line in rows[1:]:
        if not (
            m := re.fullmatch(rf"Total number of (\([^)]+\)) routes: ({COUNT})", line)
        ):
            raise ValueError(f"Invalid route total: {line}")
        if present(m[2]):
            insert(counts, m[1], int(m[2]), line)
    result: RouteTotals = {"routes_by_type": counts}
    if present(total[1]):
        result["total_routes"] = int(total[1])
    return result


def outgoing(entry: Outgoing, rows: list[str]) -> None:
    """Read the printed OIF count independently of the actual interface list."""
    if not rows:
        return
    header = _OUTGOING.fullmatch(rows[0])
    if not header:
        raise ValueError(f"Expected outgoing interface list: {rows[0]}")
    if present(header[1]):
        entry["outgoing_interface_count"] = int(header[1])
    entry["outgoing_interfaces"] = {}
    for line in rows[1:]:
        if not (m := _OIF.fullmatch(line)):
            raise ValueError(f"Invalid outgoing interface: {line}")
        item: OutgoingInterface = {}
        if present(m[3]):
            item["protocols"] = re.split(r",\s*", m[3])
        if present(m[2]):
            item["uptime"] = m[2]
        if present(m[4]):
            item["flag"] = m[4]
        insert(entry["outgoing_interfaces"], interface(m[1]), item, line)
    if present(header[2]):
        entry["outgoing_interface_flag"] = header[2]


def route(header: re.Match[str], rows: list[str]) -> Route:
    """Parse a route header and its incoming and outgoing interfaces."""
    entry: Route = {}
    if present(header["protocols"]):
        entry["protocols"] = header["protocols"].split()
    if present(header["uptime"]):
        entry["uptime"] = header["uptime"]
    if present(header["mode"]):
        entry["mode"] = header["mode"]
    if rows and (m := _INCOMING.fullmatch(rows[0])):
        if present(m[1]):
            entry["incoming_interface"] = interface(m[1])
        if present(m[2]):
            entry["rpf_neighbor"] = m[2]
        if present(m[3]):
            entry["incoming_interface_flags"] = m[3]
        if present(m[4]):
            entry["router_id"] = m[4]
        rows = rows[1:]
    outgoing(entry, rows)
    return entry


def route_tables(output: str, family: str) -> dict[str, RouteTable]:
    """Read IPv4 or IPv6 forwarding tables, including empty VRF sections."""
    vrfs: dict[str, RouteTable] = {}
    for name, rows in vrf_blocks(output, f"{family} Multicast Routing Table"):
        table: RouteTable = {"routes": {}}
        insert(vrfs, name, table, name)
        for header, body in blocks(rows, ROUTE):
            sources = table["routes"].setdefault(header["group"], {})
            insert(sources, header["source"], route(header, body), header[0])
    if not vrfs:
        raise ValueError("No multicast routing tables")
    return vrfs


class Translation(TypedDict):
    """UDP ports on an SR translation."""

    udp_src: NotRequired[int]
    udp_dst: NotRequired[int]


def translation(line: str, address: str) -> tuple[str, str, Translation]:
    """Read a translated source, group, and UDP port pair."""
    match = re.fullmatch(
        rf"SR: \(({address}),\s*({address})\) udp src: ({COUNT}),? "
        rf"udp dst\s*: ({COUNT})",
        line,
    )
    if not match:
        raise ValueError(f"Invalid SR translation: {line}")
    ports: Translation = {}
    if present(match[3]):
        ports["udp_src"] = int(match[3])
    if present(match[4]):
        ports["udp_dst"] = int(match[4])
    return match[1], match[2], ports


FabricNode = Annotated[str, SchemaDoc("Fabric node address or 'This node'.")]


class InterestedNode(TypedDict, total=False):
    """Fabric node role, uptime, and upstream neighbor."""

    role: str
    uptime: str
    rpf_neighbor: str


_NODE = re.compile(
    rf"(This node|{IPV4_ADDRESS})(?: \((?P<role>[^)]+)\))?, uptime: (?P<uptime>\S+)"
    r"(?: RPF Neighbor: (?P<rpf_neighbor>\S+))?"
)


def interested_nodes(rows: list[str]) -> dict[str, InterestedNode]:
    """Read the node list below a fabric multicast route."""
    if rows[0] != "Interested Fabric Nodes:":
        raise ValueError(f"Expected fabric node heading: {rows[0]}")
    nodes: dict[str, InterestedNode] = {}
    for row in rows[1:]:
        if not (match := _NODE.fullmatch(row)):
            raise ValueError(f"Invalid interested fabric node: {row}")
        insert(nodes, match[1], cast(InterestedNode, row_fields(match)), row)
    return nodes
