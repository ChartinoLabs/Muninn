"""Parse NX-OS 'show forwarding distribution multicast route' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName, Prefix, SchemaDoc
from muninn.tags import ParserTag

from ._cli import insert
from ._fields import interface_name
from ._mroute import Source
from ._tables import NUMBER, blocks, check_new, fields, lines, present

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_forwarding_distribution_multicast_route import (
        ShowForwardingDistributionMulticastRouteResultWithNulls,
    )


TableId = Annotated[str, SchemaDoc("Multicast forwarding table ID.")]


class OutgoingInterface(TypedDict, total=False):
    """Optional annotations and member ports for an outgoing interface."""

    flag: str
    member_l2_ports: list[str]
    l2_oiflist_index: int


class Route(TypedDict, total=False):
    """RPF or bidirectional forwarding, counters, and interface list."""

    rpf_interface: str
    bidir_rp_ordinal: int
    flags: str
    upstream_neighbor: str
    received_packets: int
    bytes: int
    outgoing_interface_count: int
    outgoing_interface_list_index: int
    outgoing_interfaces: dict[InterfaceName, OutgoingInterface]


class Table(TypedDict):
    """Reported group count and routes by group and source."""

    total_groups: NotRequired[int]
    routes: dict[Prefix, dict[Source, Route]]


class ShowForwardingDistributionMulticastRouteResult(TypedDict):
    """Multicast forwarding tables by address family and table ID."""

    address_families: dict[AddressFamily, dict[TableId, Table]]


_TABLE = (
    r"(IPv[46]) Multicast Routing (?:Table for|table) table-id: *(0x[\da-fA-F]+|\d+)"
)
_PREFIX = r"[\da-fA-F.:]+/\d+"
_ROUTE = (
    rf"\((\*|{_PREFIX}), ({_PREFIX})\), "
    rf"(?:RPF Interface: (\S+)|Bidir RP-Ordinal: ({NUMBER})), flags:(?: (\S+))?"
)
_COUNTERS = (
    r"U[pe]stream Nbr: (?P<upstream_neighbor>\S+)",
    rf"Received Packets: (?P<received_packets>{NUMBER}) Bytes: (?P<bytes>{NUMBER})",
    rf"Number of Outgoing Interfaces: (?P<outgoing_interface_count>{NUMBER})",
    rf"Outgoing Interface List Index: (?P<outgoing_interface_list_index>{NUMBER})",
)
_NUMBERS = {
    "received_packets",
    "bytes",
    "outgoing_interface_count",
    "outgoing_interface_list_index",
}


def _outgoing(route: Route, rows: list[str]) -> None:
    ports: dict[str, OutgoingInterface] = {}
    for header, body in blocks(rows, rf"({INTERFACE_NAME})(?: \(([^)]+)\))?"):
        port = OutgoingInterface()
        if present(header[2]):
            port["flag"] = header[2]
        for line in body:
            if match := re.fullmatch(r"\( Mem L2 Ports: (.*)\)", line):
                check_new(port, "member_l2_ports", line)
                port["member_l2_ports"] = [
                    interface_name(name, line) for name in match[1].split()
                ]
            elif not fields(
                line,
                (rf"l2_oiflist_index: (?P<l2_oiflist_index>{NUMBER})",),
                port,
                {"l2_oiflist_index"},
            ):
                raise ValueError(f"Invalid outgoing interface detail: {line}")
        insert(ports, interface_name(header[1], header[0]), port, header[0])
    route["outgoing_interfaces"] = ports


def _route(header: re.Match[str], rows: list[str]) -> Route:
    route = Route()
    if present(header[3]):
        name = header[3]
        route["rpf_interface"] = (
            name if name == "NULL" else interface_name(name, header[0])
        )
    if present(header[4]):
        route["bidir_rp_ordinal"] = int(header[4])
    if present(header[5]):
        route["flags"] = header[5]
    for index, line in enumerate(rows):
        if fields(line, _COUNTERS, route, _NUMBERS):
            continue
        if line == "Null Outgoing Interface List":
            check_new(route, "outgoing_interfaces", line)
            route["outgoing_interfaces"] = {}
        elif "outgoing_interfaces" not in route:
            _outgoing(route, rows[index:])
            break
        else:
            raise ValueError(f"Invalid multicast route detail: {line}")
    return route


def _table(rows: list[str]) -> Table:
    if not rows or not (
        total := re.fullmatch(rf"Total number of groups: ({NUMBER})", rows[0])
    ):
        raise ValueError(f"Missing group count: {rows[:1]}")
    table = Table(routes={})
    if present(total[1]):
        table["total_groups"] = int(total[1])
    index = 1
    if rows[1:2] == ["Legend:"]:
        index += 1
        while index < len(rows) and re.fullmatch(r"\w+ = .+", rows[index]):
            index += 1
    if table.get("total_groups") == 0 and index == len(rows):
        return table
    for header, body in blocks(rows[index:], _ROUTE):
        sources = table["routes"].setdefault(header[2], {})
        insert(sources, header[1], _route(header, body), header[0])
    return table


@register(OS.CISCO_NXOS, "show forwarding distribution ipv6 multicast route")
@register(
    OS.CISCO_NXOS,
    r"show forwarding distribution multicast route(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show forwarding distribution multicast route [vrf <vrf>]",
)
class ShowForwardingDistributionMulticastRouteParser(
    BaseParser[
        ShowForwardingDistributionMulticastRouteResult,
        "ShowForwardingDistributionMulticastRouteResultWithNulls",
    ]
):
    """Parse IPv4 and IPv6 multicast forwarding tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowForwardingDistributionMulticastRouteResult:
        """Read the CLI output."""
        result = ShowForwardingDistributionMulticastRouteResult(address_families={})
        for header, rows in blocks(lines(output), _TABLE):
            tables = result["address_families"].setdefault(header[1], {})
            insert(tables, header[2], _table(rows), header[0])
        return result
