"""Parse IOS-XR show ospfv3 vrf all-inclusive database router."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AdvertisingRouter, AreaId, LinkStateId, OspfProcessId, VrfName
from muninn.tags import ParserTag

from ._cli_lines import check_new
from ._igp_lines import NUMBER, Lines, numbers
from ._ospfv3_lsa import ROUTER, LsaHeader, read_table
from ._ospfv3_topology import InterfaceId

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ospfv3_vrf_all_inclusive_database_router import (
        ResultWithNulls,
    )


class Link(TypedDict):
    """One link identified by its local interface ID."""

    connection: str
    metric: NotRequired[int]
    neighbor_interface_id: int
    neighbor_router_id: str
    designated_router: NotRequired[bool]


class Lsa(LsaHeader):
    """Router links in an OSPFv3 LSA."""

    as_boundary_router: NotRequired[bool]
    link_count: int
    links: dict[InterfaceId, Link]


def _lsa(lines: Lines, header: LsaHeader) -> Lsa:
    boundary = lines.take("AS Boundary Router")
    count = lines.require(r"Number of Links:\s+(\d+)")
    lsa = Lsa(**header, link_count=int(count[1]), links={})
    if boundary:
        lsa["as_boundary_router"] = True
    while m := lines.take(r"Link connected to:\s+(.+)"):
        metric = lines.require(rf"Link Metric:\s+{NUMBER}")
        local = lines.require(r"Local Interface ID:\s+(\d+)")
        check_new(lsa["links"], local[1], local[0])
        peer = lines.require(r"Neighbor( \(DR\))? Interface ID:\s+(\d+)")
        router = lines.require(rf"Neighbor( \(DR\))? Router ID:\s+({IPV4_ADDRESS})")
        link = Link(
            connection=m[1],
            **numbers(metric=metric[1]),
            neighbor_interface_id=int(peer[2]),
            neighbor_router_id=router[2],
        )
        if peer[1] or router[1]:
            link["designated_router"] = True
        lsa["links"][local[1]] = link
    return lsa


class Database(TypedDict):
    """Area databases by link state ID and advertiser."""

    router_id: str
    areas: dict[AreaId, dict[LinkStateId, dict[AdvertisingRouter, Lsa]]]


class Result(TypedDict):
    """OSPFv3 databases by VRF and process."""

    vrfs: dict[VrfName, dict[OspfProcessId, Database]]


@register(OS.CISCO_IOSXR, "show ospfv3 vrf all-inclusive database router")
class ShowOspfv3VrfAllInclusiveDatabaseRouterParser(
    BaseParser[Result, "ResultWithNulls"]
):
    """Read show ospfv3 vrf all-inclusive database router output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        result = Result(vrfs={})
        while lines.line:
            header = lines.require(ROUTER)
            processes = result["vrfs"].setdefault(header[3], {})
            check_new(processes, header[2], header[0])
            database = processes[header[2]] = Database(router_id=header[1], areas={})
            while area := lines.take(r"Router Link States \(Area (\S+)\)"):
                check_new(database["areas"], area[1], area[0])
                database["areas"][area[1]] = read_table(lines, _lsa)
            if not database["areas"]:
                raise ValueError(lines.line or "Missing OSPFv3 area")
        if not result["vrfs"]:
            raise ValueError("Missing OSPFv3 database")
        return result
