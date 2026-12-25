"""Parse NX-OS 'show ip eigrp topology' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._tables import NUMBER, blocks, insert, lines, number_or_word, present, wrapped

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_eigrp_topology import (
        ShowIpEigrpTopologyResultWithNulls,
    )


AsNumber = Annotated[str, SchemaDoc("EIGRP autonomous system number.")]
Via = Annotated[str, SchemaDoc("Next hop or source printed after via.")]


class EigrpPath(TypedDict, total=False):
    """Interface and distances for an EIGRP path."""

    interface: str
    distance: int
    reported_distance: int


class EigrpRoute(TypedDict):
    """One topology entry."""

    state: str
    successors: NotRequired[int]
    feasible_distance: NotRequired[int | str]
    paths: NotRequired[dict[Via, EigrpPath]]


class EigrpTopology(TypedDict):
    """Router ID and destinations for one VRF."""

    router_id: str
    routes: dict[Prefix, EigrpRoute]


class EigrpProcess(TypedDict):
    """VRFs for one AS."""

    vrfs: dict[VrfName, EigrpTopology]


class ShowIpEigrpTopologyResult(TypedDict):
    """EIGRP topologies by AS."""

    processes: dict[AsNumber, EigrpProcess]


def _route(header: re.Match[str], rows: list[str]) -> EigrpRoute:
    route = EigrpRoute(state=header[1])
    if present(header[3]):
        route["successors"] = int(header[3])
    if present(header[4]):
        route["feasible_distance"] = number_or_word(header[4])
    for row in rows:
        match = re.fullmatch(
            rf"via ([^, ]+)(?: \(({NUMBER})/({NUMBER})\))?"
            rf"(?:, ({INTERFACE_NAME}|--?|N/A))?",
            row,
        )
        if not match or not (match[2] or match[4]):
            raise ValueError(f"Invalid EIGRP path: {row}")
        path = EigrpPath()
        if present(match[2]):
            path["distance"] = int(match[2])
        if present(match[3]):
            path["reported_distance"] = int(match[3])
        if present(match[4]):
            path["interface"] = canonical_interface_name(match[4], os=OS.CISCO_NXOS)
        insert(route.setdefault("paths", {}), match[1], path)
    return route


@register(
    OS.CISCO_NXOS,
    r"show ipv6 eigrp topology(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show ipv6 eigrp topology [vrf <vrf>]",
)
@register(
    OS.CISCO_NXOS,
    r"show ip eigrp topology(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show ip eigrp topology [vrf <vrf>]",
)
class ShowIpEigrpTopologyParser(
    BaseParser[ShowIpEigrpTopologyResult, "ShowIpEigrpTopologyResultWithNulls"]
):
    """Parse show ip eigrp topology on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.EIGRP, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpEigrpTopologyResult:
        """Parse the CLI output."""
        processes: dict[str, EigrpProcess] = {}
        heading = (
            r"IP(?:v6)?-EIGRP Topology Table for AS\((\S+)\)/ID\((\S+)\) VRF (\S+)"
        )
        network = rf"{IPV4_PREFIX}|[\da-fA-F]*:[\da-fA-F:]+/\d+"
        prefix = rf"(\S+) ({network}), ({NUMBER}) successors, FD is (.+)"
        for header, rows in blocks(lines(output), heading):
            vrfs = processes.setdefault(header[1], {"vrfs": {}})["vrfs"]
            topology = EigrpTopology(router_id=header[2], routes={})
            insert(vrfs, header[3], topology)
            if (
                rows
                and rows[0]
                == "Codes: P - Passive, A - Active, U - Update, Q - Query, R - Reply,"
            ):
                rows.pop(0)
                if rows and rows[0] == "r - reply Status, s - sia Status":
                    rows.pop(0)
            for match, paths in blocks(wrapped(rows, prefix), prefix):
                insert(topology["routes"], match[2], _route(match, paths))
        return {"processes": processes}
